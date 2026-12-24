//! Issuance uses enrolled Root state and qualified native provisioning targets.
use super::*;
use crate::proxy::tls_material::issuer;
pub(super) fn source_stamp(source:&Identity,anchor:&[u8])->[u8;32]{
    super::super::digest(b"milvago.macos.tls-issuance-source.v1",&[source.origin_runtime(),source.provision_record.bytes(),source.key_record.bytes(),source.state_record.bytes(),anchor,
        source.account.user_record.as_bytes(),source.account.group_record.as_bytes(),source.machine.as_bytes()])
}
pub(super) fn perform(source:Source,select:impl FnOnce(&super::super::VerifiedInputs)->Result<Vec<String>>,mut observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    let result=(||->Result<()>{
        source.check()?;
        let private=source.installation.private_binding()?.ok_or_else(refused)?;
        let public=source.public.public_binding()?.ok_or_else(refused)?;
        if private.bytes()!=public.bytes()||source.public.pending_binding()?.is_some(){return Err(refused());}
        let binding=Binding::parse(private.bytes(),crate::extension_update::EDITION)?;
        if candidate(&source,binding.enrollment.installation_id.clone())?!=binding||serde_json::to_vec(&binding)?.as_slice()!=private.bytes(){return Err(refused());}
        let(inputs,_)=super::super::VerifiedInputs::observe_binding(source.current_state(),super::super::BindingRef::Mac(&binding),None)?;
        let hosts=select(&inputs)?;
        if hosts.is_empty()||hosts.len()>32||hosts.windows(2).any(|pair|pair[0]>=pair[1]){return Err(refused());}
        let installation=inputs.installation_digest().iter().map(|byte|format!("{byte:02x}")).collect::<String>();
        let upstreams=issuer::Upstreams::read(&source.installation.directory().directory("tls-upstream",0,true)?,&installation).map_err(|_|refused())?;
        let context=issuer::context(&hosts,&upstreams,&installation,source.account.uid).map_err(|_|refused())?;
        let scope=crate::proxy::policy::digest(b"milvago.proxy.tls-issuance-scope.v1",&[&inputs.policy_digest(),&inputs.catalog_digest(),&serde_json::to_vec(&hosts)?]);
        let stamp=source_stamp(&source,private.bytes());
        let guard=||->Result<()>{
            source.check()?;private.check(&source.installation)?;public.check(&source.public)?;
            inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;
            if source.public.pending_binding()?.is_some()||observe()? !=(source.account,source.machine.clone()){return Err(refused());}
            source.check()?;inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;Ok(())
        };
        files::issue_tls(&source.public,&source.installation,stamp,context,scope,upstreams.commitment(),source.account.uid,source.account.gid,
            ||issuer::prepare(&hosts,&upstreams,&installation,source.account.uid,milvago_browser_agent::Timestamp::now()).map_err(|_|refused()),guard)
    })();
    let started=source.operation();let finished=source.finish();
    let timed=if let Err(error)=started.check(){Err(error)}else{Ok(())};result.and(finished).and(timed)
}
#[cfg(target_os="macos")]
pub(super) fn installed(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    perform(source,|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),observe)
}
