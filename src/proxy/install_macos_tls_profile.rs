//! Export only our completed native CA; actual GUI/MDM trust remains external.
use super::*;
use crate::proxy::tls_material::profile;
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
        let current=tls_renewal::current(&source,private.bytes(),&installation)?;
        let material=current.material();
        let stamp=tls_import_stamp(&source,private.bytes());
        let context=profile::context(material,&hosts,&installation,source.account.uid).map_err(|_|refused())?;
        let result=files::export_tls_profile(&source.public,&source.installation,stamp,context,
            ||profile::prepare(material,&hosts,&installation,source.account.uid).map_err(|_|refused()),||{
                source.check()?;private.check(&source.installation)?;public.check(&source.public)?;current.check(&source)?;
                inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;
                if source.public.pending_binding()?.is_some()||observe()? !=(source.account,source.machine.clone()){return Err(refused());}
                source.check()?;private.check(&source.installation)?;public.check(&source.public)?;current.check(&source)?;
                if source.public.pending_binding()?.is_some(){return Err(refused());}
                inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now())?;Ok(())
            });
        result.and(current.close())
    })();
    let started=source.operation();let finished=source.finish();
    let timed=if let Err(error)=started.check(){Err(error)}else{Ok(())};result.and(finished).and(timed)
}
#[cfg(target_os="macos")]
pub(super) fn installed(source:Source,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{
    perform(source,|inputs|crate::proxy::routing_scope::RoutingScope::installed(inputs).map(|scope|scope.native_tls_hosts()).map_err(|_|refused()),observe)
}
