//! A fresh authenticated caller reconciles data, replaces one TLS generation,
//! and cleans only its known retired objects. Records never activate the proxy.
use super::*;
use files::tls_renewal as storage;
use crate::proxy::tls_material::{archive::Archive,renewal_data::Data,generation::Receipt,VerifiedImport};
pub(super) struct Current{managed:files::ManagedIssuer,initial:files::Initial,loaded:Option<Loaded>,view:storage::View,material:VerifiedImport}
impl Current{
    pub(super) fn material(&self)->&VerifiedImport{&self.material}
    pub(super) fn receipt(&self)->&Receipt{self.view.data().receipt()}
    pub(super) fn check(&self,source:&Source)->Result<()>{
        source.check()?;self.check_data(source)?;source.check()
    }
    fn check_data(&self,source:&Identity)->Result<()>{
        source.check()?;self.check_files(source)
    }
    fn check_files(&self,source:&Identity)->Result<()>{
        self.managed.check(&source.installation)?;self.initial.check(&source.installation)?;
        if let Some(value)=&self.loaded{value.record.check(&source.installation)?;}
        if source.installation.has_entry(storage::PENDING)?||source.installation.has_entry(storage::WRITING)?||source.public.has_entry(storage::STAGE)?{return Err(refused());}
        self.view.check(&source.public,"proxy-tls")
    }
    pub(super) fn close(self)->Result<()>{let a=self.view.close();let b=self.loaded.map(Loaded::close).transpose().map(|_|());let c=self.initial.close();let d=self.managed.close();a.and(b).and(c).and(d)}
}
pub(super) fn current(source:&Source,anchor:&[u8],installation:&str)->Result<Current>{
    source.check()?;
    let value=current_data(source,anchor,installation,&||source.check())?;value.check(source)?;Ok(value)
}
fn current_data(source:&Identity,anchor:&[u8],installation:&str,lease:&impl Fn()->Result<()>)->Result<Current>{
    lease()?;source.check()?;
    let stamp=tls_issue::source_stamp(source,anchor);let managed=files::managed_tls_issuer(&source.installation,installation,stamp,source.account.uid,source.account.gid)?;
    lease()?;source.check()?;
    let initial=files::initial_tls(&source.installation,tls_import_stamp(source,anchor),managed.archive(),source.account.uid,source.account.gid)?;
    lease()?;source.check()?;
    let loaded=loaded(source,storage::CURRENT,stamp,installation,managed.archive().ca())?;
    let material=if let Some(value)=&loaded{value.data.live().map_err(|_|refused())?}else{managed.live(&source.installation)?};
    if material.hosts()!=managed.archive().hosts(){return Err(refused());}
    let receipt=storage::receipt(&source.public,"proxy-tls",source.account.uid)?;
    let view=current_view(source,&initial,loaded.as_ref(),receipt)?;
    if material.commitment()!=view.data().receipt().material{return Err(refused());}
    let current=Current{managed,initial,loaded,view,material};current.check_data(source)?;lease()?;Ok(current)
}
// Administrative TLS inspection exposes only public scope/receipt and its
// original expiry budget, never material, signing keys or active Source.
pub(super) struct ReadCurrent{current:Current,budget:Budget}
impl ReadCurrent{
    pub(super) fn capture(identity:&Identity,anchor:&[u8],installation:&str,lease:&impl Fn()->Result<()>)->Result<Self>{
        let current=current_data(identity,anchor,installation,lease)?;
        let budget=Budget::capture_at(current.material(),identity.operation())?;
        let value=Self{current,budget};value.check(identity,lease)?;Ok(value)
    }
    pub(super) fn check(&self,identity:&Identity,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;identity.operation().check()?;self.budget.check()?;self.current.check_data(identity)?;lease()
    }
    // The caller supplies its original parent View, not a reconstructed Source.
    pub(super) fn check_parent(&self,identity:&Identity,guard:&impl Fn()->Result<()>)->Result<()>{
        guard()?;identity.operation().check()?;self.budget.check()?;
        self.current.check_files(identity)?;
        identity.operation().check()?;self.budget.check()?;guard()
    }
    pub(super) fn hosts(&self)->&[String]{self.current.material().hosts()}
    pub(super) fn receipt(&self)->&Receipt{self.current.receipt()}
    pub(super) fn budget(&self)->Budget{self.budget}
    pub(super) fn close(self)->Result<()>{let closed=self.current.close();closed.and(self.budget.check())}
}
struct Loaded{record:Record,data:Data}
#[derive(Clone,Copy)]
pub(super) struct Budget{expires:milvago_browser_agent::Timestamp,deadline:Instant}
#[cfg(test)]
std::thread_local!{static NEXT_CAP:std::cell::Cell<Option<std::time::Duration>>=const{std::cell::Cell::new(None)};}
impl Budget{
    #[cfg(test)]
    pub(super) fn cap_next_for_test(limit:std::time::Duration){
        assert!(!limit.is_zero()&&limit<=std::time::Duration::from_secs(30));
        NEXT_CAP.with(|value|{assert!(value.get().is_none());value.set(Some(limit));});
    }
    #[cfg(test)]
    pub(super) fn cap_consumed_for_test()->bool{NEXT_CAP.with(|value|value.get().is_none())}
    pub(super) fn constrain(self,other:Self)->Self{
        Self{expires:self.expires.min(other.expires),deadline:self.deadline.min(other.deadline)}
    }
    #[cfg(test)]
    pub(super) fn expired_mono_for_test(mut self)->Self{
        self.deadline=Instant::now()-std::time::Duration::from_millis(1);self
    }
    pub(super) fn capture(material:&VerifiedImport)->Result<Self>{
        Self::capture_at(material,BootstrapBudget::capture(std::time::Duration::from_secs(30))?)
    }
    pub(super) fn capture_at(material:&VerifiedImport,operation:BootstrapBudget)->Result<Self>{
        operation.check()?;
        let expires=material.expires_at().map_err(|_|refused())?;let left=std::time::Duration::try_from(expires-milvago_browser_agent::Timestamp::now()).map_err(|_|refused())?;
        if left.is_zero(){return Err(refused());}
        let deadline=operation.deadline.min(Instant::now().checked_add(left).ok_or_else(refused)?);
        #[cfg(test)]
        let deadline=if let Some(limit)=NEXT_CAP.with(|value|value.take()){
            deadline.min(Instant::now().checked_add(limit).ok_or_else(refused)?)
        }else{deadline};
        Ok(Self{expires,deadline})
    }
    pub(super) fn check(self)->Result<()>{if milvago_browser_agent::Timestamp::now()>=self.expires||Instant::now()>=self.deadline{Err(refused())}else{Ok(())}}
}
impl Loaded{
    fn close(self)->Result<()>{self.record.close()}
    fn matches(&self,receipt:&Receipt)->bool{receipt.intent_sha256==crate::sha256_hex(self.record.bytes())}
}
fn loaded(source:&Identity,name:&'static str,stamp:[u8;32],installation:&str,ca:&[u8])->Result<Option<Loaded>>{
    if !source.installation.has_entry(name)?{return Ok(None);}
    let record=storage::record(&source.installation,name)?;
    let data=Data::parse(record.bytes(),stamp,installation,source.account.uid,source.account.gid,ca).map_err(|_|refused())?;
    record.check(&source.installation)?;Ok(Some(Loaded{record,data}))
}
fn same(a:&Receipt,b:&Receipt)->Result<bool>{Ok(serde_json::to_vec(a)?==serde_json::to_vec(b)?)}
fn current_view(source:&Identity,initial:&files::Initial,current:Option<&Loaded>,receipt:Receipt)->Result<storage::View>{
    let view=if let Some(value)=current{
        value.record.check(&source.installation)?;
        if !value.matches(&receipt){return Err(refused());}value.data.view(receipt).map_err(|_|refused())?
    }else{
        initial.check(&source.installation)?;if !same(initial.view().receipt(),&receipt)?{return Err(refused());}initial.view().clone()
    };
    storage::View::open(&source.public,"proxy-tls",view)
}
fn check_current(source:&Source,current:Option<&Loaded>,view:&storage::View,guard:&mut impl FnMut()->Result<()>)->Result<()>{
    guard()?;if let Some(value)=current{value.record.check(&source.installation)?;}view.check(&source.public,"proxy-tls")?;guard()?;
    if let Some(value)=current{value.record.check(&source.installation)?;}view.check(&source.public,"proxy-tls")
}
fn run(source:&Source,managed:&files::ManagedIssuer,initial:&files::Initial,stamp:[u8;32],installation:&str,hosts:&[String],mut guard:impl FnMut()->Result<()>,mut lease:impl FnMut()->Result<()>)->Result<Budget>{
    let uid=source.account.uid;let gid=source.account.gid;
    // At most one reconciliation/abandonment, one fresh preparation, and its
    // publication. Never loop on an unbounded sequence of new signing effects.
    for _ in 0..3{
        guard()?;
        let current=loaded(source,storage::CURRENT,stamp,installation,managed.archive().ca())?;
        let pending=loaded(source,storage::PENDING,stamp,installation,managed.archive().ca())?;
        for value in current.iter().chain(pending.iter()){
            let archive=value.data.archive().map_err(|_|refused())?;
            if archive.hosts()!=hosts||archive.upstream_hashes()!=managed.archive().upstream_hashes(){return Err(refused());}
        }
        let receipt=storage::receipt(&source.public,"proxy-tls",uid)?;
        if let Some(pending)=pending{
            let pending_published=pending.matches(&receipt);
            if current.as_ref().is_some_and(|value|value.matches(&receipt))&&pending_published{return Err(refused());}
            if source.installation.has_entry(storage::WRITING)?{return Err(refused());}
            let previous=pending.data.previous().map_err(|_|refused())?;
            let mut new;
            let old;
            let budget;
            if pending_published{
                budget=pending.data.live().ok().and_then(|value|Budget::capture_at(&value,source.operation()).ok());
                new=storage::View::open(&source.public,"proxy-tls",pending.data.view(receipt).map_err(|_|refused())?)?;
                guard()?;pending.record.check(&source.installation)?;new.durable(&source.public,"proxy-tls")?;old=None;
            }else{
                let mut current_view=current_view(source,initial,current.as_ref(),receipt)?;
                if !same(current_view.data().receipt(),previous.receipt())?{return Err(refused());}
                check_current(source,current.as_ref(),&current_view,&mut guard)?;pending.record.check(&source.installation)?;
                let material=match pending.data.live(){
                    Ok(value)=>value,
                    Err(_)=>{
                        // Expired/unusable unpublished data is never published.
                        // A fresh Source can explicitly abandon only the exact
                        // known pending data while its previous generation holds.
                        storage::discard_unpublished(&source.public,&pending.data,installation,uid,gid,||{
                            check_current(source,current.as_ref(),&current_view,&mut guard)?;pending.record.check(&source.installation)
                        },&mut lease)?;
                        check_current(source,current.as_ref(),&current_view,&mut guard)?;
                        storage::discard_pending(&source.installation,pending.record)?;current_view.close()?;
                        if let Some(value)=current{value.close()?;}continue;
                    },
                };
                budget=Some(Budget::capture_at(&material,source.operation())?);
                if source.public.has_entry(storage::STAGE)?{
                    let staged=storage::receipt(&source.public,storage::STAGE,uid);
                    match staged{
                        Ok(receipt)=>{new=storage::View::open(&source.public,storage::STAGE,pending.data.view(receipt).map_err(|_|refused())?)?;},
                        Err(_)=>{
                            storage::discard_unpublished(&source.public,&pending.data,installation,uid,gid,||{
                                check_current(source,current.as_ref(),&current_view,&mut guard)?;pending.record.check(&source.installation)
                            },&mut lease)?;
                            new=storage::stage(&source.public,&pending.data,&material,uid,gid,||{
                                check_current(source,current.as_ref(),&current_view,&mut guard)?;pending.record.check(&source.installation)?;budget.ok_or_else(refused)?.check()
                            },||{lease()?;budget.ok_or_else(refused)?.check()})?;
                        },
                    }
                }else{
                    new=storage::stage(&source.public,&pending.data,&material,uid,gid,||{
                        check_current(source,current.as_ref(),&current_view,&mut guard)?;pending.record.check(&source.installation)?;budget.ok_or_else(refused)?.check()
                    },||{lease()?;budget.ok_or_else(refused)?.check()})?;
                }
                #[cfg(test)]files::fault(files::Fault::RenewBeforeSwap)?;
                storage::exchange(&source.public,&pending.data,&mut current_view,&mut new,||{
                    guard()?;pending.record.check(&source.installation)?;if let Some(value)=&current{value.record.check(&source.installation)?;}budget.ok_or_else(refused)?.check()
                },||{lease()?;budget.ok_or_else(refused)?.check()})?;
                old=Some(current_view);
            }
            guard()?;pending.record.check(&source.installation)?;new.check(&source.public,"proxy-tls")?;
            let committed=storage::promote(&source.installation,pending.record,current.as_ref().map(|value|&value.record))?;
            #[cfg(test)]files::fault(files::Fault::RenewPromoted)?;
            if let Some(value)=current{value.close()?;}if let Some(value)=old{value.close()?;}
            storage::retire(&source.public,&previous,installation,uid,gid,||{
                guard()?;committed.check(&source.installation)?;new.check(&source.public,"proxy-tls")
            },&mut lease)?;
            committed.durable(&source.installation)?;new.durable(&source.public,"proxy-tls")?;guard()?;committed.check(&source.installation)?;
            committed.close()?;new.close()?;
            if let Some(budget)=budget{if budget.check().is_ok()&&pending.data.live().is_ok(){#[cfg(test)]files::fault(files::Fault::RenewAck)?;return Ok(budget);}}continue;
        }
        let view=current_view(source,initial,current.as_ref(),receipt)?;
        check_current(source,current.as_ref(),&view,&mut guard)?;
        if source.public.has_entry(storage::STAGE)?{
            let value=current.as_ref().ok_or_else(refused)?;let previous=value.data.previous().map_err(|_|refused())?;
            storage::retire(&source.public,&previous,installation,uid,gid,||check_current(source,current.as_ref(),&view,&mut guard),&mut lease)?;
        }
        if source.installation.has_entry(storage::WRITING)?{
            check_current(source,current.as_ref(),&view,&mut guard)?;
            if source.public.has_entry(storage::STAGE)?{return Err(refused());}storage::abandon_writing(&source.installation)?;
        }
        let archive=current.as_ref().map(|value|value.data.archive()).transpose().map_err(|_|refused())?;
        let archive:&Archive=archive.as_ref().unwrap_or_else(||managed.archive());
        if archive.hosts()!=hosts||archive.ca()!=managed.archive().ca()||archive.upstream_hashes()!=managed.archive().upstream_hashes(){return Err(refused());}
        let now=milvago_browser_agent::Timestamp::now();let possible=managed.validate(&source.installation,hosts,now)?;
        let expires=archive.earliest_leaf_expiry().map_err(|_|refused())?;
        if expires>now+time::Duration::days(7){
            let material=if let Some(value)=&current{value.data.live().map_err(|_|refused())?}else{managed.live(&source.installation)?};
            let budget=Budget::capture_at(&material,source.operation())?;
            if material.commitment()!=archive.commitment(){return Err(refused());}
            check_current(source,current.as_ref(),&view,&mut guard)?;
            if let Some(value)=&current{value.record.durable(&source.installation)?;}else{initial.durable(&source.installation)?;}
            view.durable(&source.public,"proxy-tls")?;check_current(source,current.as_ref(),&view,&mut guard)?;view.close()?;
            if let Some(value)=current{value.close()?;}budget.check()?;#[cfg(test)]files::fault(files::Fault::RenewAck)?;return Ok(budget);
        }
        if expires>now&&possible<=expires+time::Duration::days(1){return Err("managed TLS CA rotation is required before leaf renewal can extend validity".into());}
        check_current(source,current.as_ref(),&view,&mut guard)?;
        let prepared=managed.prepare(&source.installation,hosts,now)?;
        let data=Data::prepare(stamp,installation,uid,gid,prepared.material(),view.data()).map_err(|_|refused())?;
        check_current(source,current.as_ref(),&view,&mut guard)?;
        if source.public.has_entry(storage::STAGE)?{return Err(refused());}
        let record=storage::create(&source.installation,&data.encode().map_err(|_|refused())?)?;
        #[cfg(test)]files::fault(files::Fault::RenewIntent)?;
        guard()?;record.check(&source.installation)?;record.close()?;view.close()?;if let Some(value)=current{value.close()?;}
    }
    Err(refused())
}
pub(super) fn require_absent(source:&Source)->Result<()>{
    require_absent_data(source)
}
pub(super) fn require_absent_data(source:&Identity)->Result<()>{
    for name in [
        "tls-upstream.intent.json", "tls-upstream", ".tls-upstream.pending",
        "tls-issuer", ".tls-issuer.pending", "tls-source", ".tls-source.pending",
        "tls-issuance.intent.json", "tls-issuance.complete.json", "tls-import.intent.json", "tls-import.complete.json",
        "tls-profile.intent.json", storage::CURRENT, storage::PENDING, storage::WRITING,
    ] {
        if source.installation.has_entry(name)? { return Err(refused()); }
    }
    for name in ["proxy-tls", ".proxy-tls.pending", "proxy-tls-keys", ".proxy-tls-keys.pending",
        storage::STAGE, "proxy-trust", ".proxy-trust.pending"] {
        if source.public.has_entry(name)? { return Err(refused()); }
    }
    Ok(())
}
pub(super) fn perform(source:Source,select:impl FnOnce(&super::super::VerifiedInputs)->Result<Vec<String>>,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    perform_with_scope(source,select,observe,false)
}
pub(super) fn maintain(source:Source,select:impl FnOnce(&super::super::VerifiedInputs)->Result<Vec<String>>,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    perform_with_scope(source,select,observe,true)
}
fn perform_with_scope(source:Source,select:impl FnOnce(&super::super::VerifiedInputs)->Result<Vec<String>>,mut observe:impl FnMut()->Result<(Account,String)>,allow_absent:bool)->Result<()>{
    let mut acknowledgement=None;
    let result=(||->Result<()>{
        source.check()?;let private=source.installation.private_binding()?.ok_or_else(refused)?;let public=source.public.public_binding()?.ok_or_else(refused)?;
        if private.bytes()!=public.bytes()||source.public.pending_binding()?.is_some(){return Err(refused());}
        let binding=Binding::parse(private.bytes(),crate::extension_update::EDITION)?;
        if candidate(&source,binding.enrollment.installation_id.clone())?!=binding||serde_json::to_vec(&binding)?.as_slice()!=private.bytes(){return Err(refused());}
        let(inputs,_)=super::super::VerifiedInputs::observe_binding(source.current_state(),super::super::BindingRef::Mac(&binding),None)?;
        let hosts=select(&inputs)?;
        if hosts.is_empty(){
            if !allow_absent{return Err(refused());}
            let check=||->Result<()>{
                phase_lease(&source,None)?;
                source.check()?;
                private.check_bytes(&source.installation)?;
                public.check_bytes(&source.public)?;
                if source.public.pending_binding()?.is_some(){return Err(refused());}
                inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;
                require_absent(&source)
            };
            check()?;
            if observe()? !=(source.account,source.machine.clone()){return Err(refused());}
            check()?;
            private.close().and(public.close())?;
            acknowledgement=Some((inputs,None));
            return Ok(());
        }
        if hosts.len()>32||hosts.windows(2).any(|pair|pair[0]>=pair[1]){return Err(refused());}
        let installation=inputs.installation_digest().iter().map(|byte|format!("{byte:02x}")).collect::<String>();
        let stamp=tls_issue::source_stamp(&source,private.bytes());let managed=files::managed_tls_issuer(&source.installation,&installation,stamp,source.account.uid,source.account.gid)?;
        if hosts!=managed.archive().hosts(){return Err(refused());}
        let initial=files::initial_tls(&source.installation,tls_import_stamp(&source,private.bytes()),managed.archive(),source.account.uid,source.account.gid)?;
        let guard=||->Result<()>{
            source.check()?;private.check(&source.installation)?;public.check(&source.public)?;managed.check(&source.installation)?;initial.check(&source.installation)?;
            inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;
            if source.public.pending_binding()?.is_some()||observe()?!=(source.account,source.machine.clone()){return Err(refused());}
            source.check()?;private.check(&source.installation)?;public.check(&source.public)?;managed.check(&source.installation)?;initial.check(&source.installation)?;
            if source.public.pending_binding()?.is_some(){return Err(refused());}inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;Ok(())
        };
        let result=run(&source,&managed,&initial,stamp,&installation,&hosts,guard,||{
            source.operation().check()?;inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map(|_|()).map_err(|_|refused())
        });
        let a=initial.close();let b=managed.close();let c=private.close();let d=public.close();let budget=result?;a?;b?;c?;d?;budget.check()?;acknowledgement=Some((inputs,Some(budget)));Ok(())
    })();
    let started=source.operation();let closed=source.finish();
    #[cfg(test)]if let Some((_,Some(budget)))=acknowledgement.as_ref(){files::wait_expiry_for_test(files::Fault::RenewAckExpiryDelay,budget.expires)?;}
    let time=if let Err(error)=started.check(){Err(error)}else if let Some((inputs,budget))=acknowledgement{
        inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map(|_|()).map_err(|_|refused())
            .and_then(|_|budget.map_or(Ok(()),Budget::check))
    }else{Ok(())};
    result.and(closed).and(time)
}
#[cfg(target_os="macos")]
pub(super) fn installed(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    perform(source,|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),observe)
}
