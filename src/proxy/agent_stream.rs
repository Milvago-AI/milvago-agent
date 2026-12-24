//! Actual authenticated native TCP ingress. No public data constructor issues
//! application proof; the caller retains the genuine pending channel and quotas.
use super::{owner::{Owner,Lease},clock,transport::{self,DeadlineGuard,IoDeadline},custody,flow_protocol::Metadata,routing_scope::Binding,macos::ConnectedApplication,worker::Verifier,tls_material::Material};
use std::{io,sync::{Arc,atomic::{AtomicBool,Ordering}},time::{Duration,Instant,SystemTime},os::unix::net::UnixStream};

pub(in crate::proxy) struct Checks{
    pub(in crate::proxy) owner:&'static Owner,pub(in crate::proxy) lease:Lease,
    pub(in crate::proxy) flow:Arc<AtomicBool>,pub(in crate::proxy) gate:Arc<AtomicBool>,pub(in crate::proxy) service:Arc<AtomicBool>,
    pub(in crate::proxy) reply_retained:Arc<AtomicBool>,
    pub(in crate::proxy) request:IoDeadline,
}
fn denied()->io::Error{io::ErrorKind::PermissionDenied.into()}
impl Checks{
    fn flags(&self)->io::Result<()>{if super::service::requested()||self.flow.load(Ordering::Acquire)||self.gate.load(Ordering::Acquire)||self.service.load(Ordering::Acquire){Err(denied())}else{Ok(())}}
    fn current(&self)->io::Result<Duration>{
        self.flags()?;
        let left=self.owner.admitted_remaining(&self.lease).map_err(|_|denied())?;
        self.flags()?;Ok(left)
    }
    pub(in crate::proxy) fn request_remaining(&self)->io::Result<Duration>{Ok(self.current()?.min(self.request.remaining().map_err(|_|denied())?))}
    pub(in crate::proxy) fn inputs(&self)->&super::policy::VerifiedInputs{self.lease.inputs()}
}
struct Base{checks:Arc<Checks>,policy:Arc<clock::Cap>}
impl Base{fn remaining(&self)->io::Result<Duration>{Ok(self.checks.current()?.min(self.policy.remaining().map_err(|_|denied())?))}}
struct RequestGuard{base:Arc<Base>,deadline:IoDeadline,raw_end:u64,lapsed:AtomicBool,response:AtomicBool,reply:std::sync::Mutex<Option<super::lifecycle::ReplyWatch>>,retained_response:std::sync::Mutex<Option<Arc<ResponseGuard>>>}
impl DeadlineGuard for RequestGuard{
    fn remaining(&self)->io::Result<Duration>{
        if self.lapsed.load(Ordering::Acquire){return Err(denied());}
        let result=(||{
            let now=clock::now().map_err(|_|denied())?;
            let raw=self.raw_end.checked_sub(now).filter(|v|*v!=0).map(Duration::from_nanos).ok_or_else(denied)?;
            Ok(self.base.remaining()?.min(self.base.checks.request_remaining()?).min(self.deadline.remaining().map_err(|_|denied())?).min(raw))
        })();if result.is_err(){self.lapsed.store(true,Ordering::Release);}result
    }
    fn response_supported(&self)->bool{true}
    fn prepare_response(&self)->io::Result<Arc<dyn DeadlineGuard>>{
        let capture=clock::capture().map_err(|_|denied())?.ok_or_else(denied)?;
        self.remaining()?;
        if self.response.swap(true,Ordering::AcqRel){return Err(denied());}
        let watch=self.reply.try_lock().map_err(|_|denied())?.take().ok_or_else(denied)?;
        watch.remaining().map_err(|_|denied())?;
        let raw=capture.cap(Duration::from_secs(180)).map_err(|_|denied())?;
        let wall=SystemTime::now().checked_add(Duration::from_secs(180)).ok_or_else(denied)?;
        let deadline=IoDeadline::new(Instant::now()+Duration::from_secs(180),wall).map_err(|_|denied())?;
        // This retains cancellation/quotas only. Request IO still uses its
        // original clocks through the last flush; a failure activates no reply.
        self.base.checks.reply_retained.store(true,Ordering::Release);
        self.remaining()?;
        let response=Arc::new(ResponseGuard{checks:self.base.checks.clone(),watch,raw,deadline,lapsed:AtomicBool::new(false)});
        response.remaining()?;
        let mut retained=self.retained_response.try_lock().map_err(|_|denied())?;
        if retained.is_some(){return Err(denied());}*retained=Some(response.clone());
        Ok(response)
    }
}
struct ResponseGuard{checks:Arc<Checks>,watch:super::lifecycle::ReplyWatch,raw:clock::Cap,deadline:IoDeadline,lapsed:AtomicBool}
impl DeadlineGuard for ResponseGuard{
    fn remaining(&self)->io::Result<Duration>{
        if self.lapsed.load(Ordering::Acquire){return Err(denied());}
        let result=(||{self.checks.flags()?;Ok(self.watch.remaining().map_err(|_|denied())?.min(self.raw.remaining().map_err(|_|denied())?).min(self.deadline.remaining().map_err(|_|denied())?))})();
        if result.is_err(){self.lapsed.store(true,Ordering::Release);}result
    }
}
fn unavailable()->super::mach::Error{super::mach::Error::Closed}

#[allow(clippy::too_many_arguments)]
pub(in crate::proxy) fn serve(stream:UnixStream,upstream:UnixStream,metadata:&Metadata,binding:&Binding,observed:ConnectedApplication,verifier:&Verifier,checks:Arc<Checks>,policy:Arc<clock::Cap>,deadline:IoDeadline,raw_end:u64,token:&[u8;32],material:Material)->Result<(),super::mach::Error>{
    let codec=binding.codec.ok_or_else(unavailable)?;
    if !binding.inspection&&!binding.capture{return Err(unavailable());}
    if binding.kind!=crate::detection::ApplicationKind::Native||metadata.hostname()!=Some(codec.host){return Err(unavailable());}
    // Root's carrier preserves the original interface. Name-only flows still
    // require an app-aware native resolver before any concrete address permit.
    let address=metadata.address().ok_or_else(unavailable)?;
    let base=Arc::new(Base{checks:checks.clone(),policy});
    let guard=Arc::new(RequestGuard{base,deadline,raw_end,lapsed:AtomicBool::new(false),response:AtomicBool::new(false),reply:std::sync::Mutex::new(None),retained_response:std::sync::Mutex::new(None)});
    guard.remaining().map_err(|_|unavailable())?;
    let scope=custody::Scope::new([binding.host.clone()]).map_err(|_|unavailable())?;
    let authority=Arc::new(custody::Authority::new().map_err(|_|unavailable())?);
    let codec_digest=codec.digest();let material_digest=material.digest();
    let review_ready=codec.supports_native_review()&&super::broker::reviews::available();
    let native_unit=super::flow_protocol::stream_binding(token,metadata).map_err(|_|unavailable())?;
    let runtime=super::runtime::installed().map_err(|_|unavailable())?.digest();
    // The existing admission slot belongs to the outer AcceptedChannel. This
    // local slot is also retained through TLS response and both stream drops.
    let budget=transport::SessionBudget::new(1).map_err(|_|unavailable())?;
    let session=budget.reserve().map_err(|_|unavailable())?.accept_json_unix_guarded_with(stream,&material.identity,&scope,deadline,guard.clone(),|request|{
        let (request,model)=codec.authorize_model(checks.inputs(),binding.facts.get("tool").map(String::as_str).unwrap_or(""),request)
            .map_err(transport::SessionError::Inspection)?;
        let mut facts=binding.facts.clone();facts.insert("model".into(),model.clone());
        let fact_bytes=serde_json::to_vec(&facts).map_err(|_|transport::SessionError::Configuration)?;
        let owner=super::policy::digest(b"milvago.proxy.native-authority.v1",&[&checks.lease.authority_digest(),&runtime,&material_digest]);
        let unit=super::policy::digest(b"milvago.proxy.native-unit.v2",&[binding.application_id.as_bytes(),&native_unit,&codec_digest,&fact_bytes]);
        let inputs=checks.inputs();
        let context=custody::Context::new(owner,inputs.policy_digest(),inputs.catalog_digest(),format!("uid:{}",observed.uid()),observed.process_digest(),unit,inputs.authorization_generation(),inputs.policy().revision).map_err(transport::SessionError::Context)?;
        let lease=checks.owner.with_current(&checks.lease,|_,current|authority.publish(context,deadline.monotonic().min(current.monotonic()))).map_err(|_|transport::SessionError::Configuration)?;
        codec.inspect_native_json_with_review(inputs,request,lease.context(),facts,deadline.monotonic(),review_ready,|_|())
            .map(|(inspection,())|inspection).map_err(transport::SessionError::Inspection)
    }).map_err(|_|unavailable())?;
    let ready=if session.decision()==custody::Decision::Confirm{
        super::broker::reviews::request(session,authority.clone(),observed.uid(),guard.clone())
            .and_then(|approved|approved.into_ready(&authority)).map_err(|_|unavailable())?
    }else{session.authorize(&authority,None).map_err(|_|unavailable())?};
    // Security.framework may block. Keep it outside the configuration send
    // fence, then revalidate the same Owner publication under that fence.
    guard.remaining().map_err(|_|unavailable())?;
    observed.recheck(&binding.policy,deadline.monotonic(),verifier).map_err(super::mach::Error::Peer)?;
    guard.remaining().map_err(|_|unavailable())?;
    let reply=checks.owner.with_reply_current(&checks.lease,|_,current,watch|{
        let mut saved=guard.reply.try_lock().map_err(|_|transport::SessionError::Configuration)?;
        if saved.is_some(){return Err(transport::SessionError::Configuration);}*saved=Some(watch);drop(saved);
        let context=authority.lease().map_err(transport::SessionError::Context)?;
        let route=custody::RoutePolicy::new(&scope,binding.host.clone(),context.context().clone(),[]).map_err(|_|transport::SessionError::Configuration)?
            .resolve([address],deadline.monotonic().min(current.monotonic())).map_err(|_|transport::SessionError::Configuration)?;
        let wall=SystemTime::now().checked_add(Duration::from_secs(180)).ok_or(transport::SessionError::Configuration)?;
        let response=IoDeadline::new(Instant::now()+Duration::from_secs(180),wall).map_err(transport::SessionError::Transport)?;
        ready.send_via_budget(&authority,|budget|transport::Upstream::establish_mediated_with_budget(route,&material.upstream,budget,|destination,budget|{
            let stream=super::upstream_wire::Client::connect(upstream,destination,budget).map_err(|error|transport::Error::Io(error.kind()))?;
            Ok(Box::new(stream))
        }),response)
    }).map_err(|_|unavailable())?;
    reply.relay().map_err(|_|unavailable())?;Ok(())
}
