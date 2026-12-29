//! Qualified application routes grant no TLS, plaintext or confirmation authority.
//! Real OS app proof and the final compiled request policy checks remain mandatory.
use super::{application::ApplicationPolicy,policy::VerifiedInputs};
use crate::detection::{ApplicationKind,ApplicationOrigin,ProxyApplication,QualifiedSystem};
use super::inspection::dlp;
use std::{collections::{BTreeMap,BTreeSet},time::Instant};

pub(super) const MAX_BINDINGS:usize=32;
#[derive(Debug,PartialEq,Eq)]
pub(super) enum Error{Unavailable,Policy,Limit}
pub(super) struct Binding{pub(super) application_id:String,pub(super) policy:ApplicationPolicy,pub(super) host:String,pub(super) block:bool,pub(super) inspection:bool,pub(super) capture:bool,pub(super) kind:ApplicationKind,pub(super) facts:BTreeMap<String,String>,pub(super) codec:Option<super::codec::CompiledCodec>}
pub(super) struct RoutingScope{bindings:Vec<Binding>}

fn class(app:&ProxyApplication)->Option<(ApplicationKind,&'static str)>{
    if let Some(class)=super::edition_application_class(app){return Some(class);}
    if app.signing.origin!=ApplicationOrigin::DeveloperId{return None;}
    let browser=matches!((app.tool.as_str(),app.signing.team_id.as_str(),app.signing.identifier.as_str()),
        ("chrome","EQHXZ8M8AV","com.google.Chrome")|("firefox","43AQ936H96","org.mozilla.firefox"));
    (browser&&app.kind==ApplicationKind::Browser).then_some((ApplicationKind::Browser,""))
}
fn provider_host(provider:&str,host:&str)->bool{
    matches!((provider,host),("chatgpt","chatgpt.com"|"chat.openai.com")|("claude","claude.ai"))
}
fn block(policy:&dlp::Policy,facts:BTreeMap<String,String>)->Result<bool,Error>{
    // Block wins in the canonical engine. A positively matching subset of its
    // active block rules therefore suffices, without guessing text/model/upload.
    let mut probe=policy.clone();
    probe.rules.retain(|rule|rule.mode==dlp::Mode::Active&&matches!(rule.consequence,dlp::Effect::Block)&&!rule.review);
    if probe.rules.is_empty(){return Ok(false);}
    let result=dlp::evaluate(&dlp::Input{policy:probe,texts:BTreeMap::new(),facts,upload:None}).map_err(|_|Error::Policy)?;
    Ok(result.action=="block"&&result.decisions.iter().any(|decision|
        decision.mode==dlp::Mode::Active&&decision.consequence=="block"&&decision.condition==dlp::Truth::True&&decision.scope==dlp::Truth::True))
}
fn may_enforce(policy:&dlp::Policy,facts:&BTreeMap<String,String>)->Result<bool,Error>{
    let mut probe=policy.clone();
    probe.rules.retain(|rule|rule.mode==dlp::Mode::Active&&!matches!(rule.consequence,dlp::Effect::Observe));
    if probe.rules.is_empty(){return Ok(false);}
    for rule in &mut probe.rules{rule.consequence=dlp::Effect::Block;rule.review=false;rule.message.clear();}
    // Missing texts/upload/model remain Unknown in the canonical evaluator.
    // Preserve every original condition and detector: False AND Unknown must
    // remain False, rather than routing a certainly unrelated application.
    let result=dlp::evaluate(&dlp::Input{policy:probe,texts:BTreeMap::new(),facts:facts.clone(),upload:None}).map_err(|_|Error::Policy)?;
    Ok(!result.decisions.is_empty())
}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Purpose { Network, NativeTls }

impl RoutingScope{
    #[cfg(test)]
    pub(super) fn for_test(inputs:&VerifiedInputs,system:&QualifiedSystem)->Result<Self,Error>{Self::from_system(inputs,system)}
    #[cfg(target_os="macos")]
    pub(super) fn installed(inputs:&VerifiedInputs)->Result<Self,Error>{
        let system=super::macos::current_application_system().map_err(|_|Error::Unavailable)?;
        Self::from_system(inputs,&system)
    }
    fn from_system(inputs:&VerifiedInputs,system:&QualifiedSystem)->Result<Self,Error>{
        Self::select(inputs,system,Purpose::Network)
    }
    // Installation, preflight and renewal consume only the native issuer's host list.
    // Never return a partial flow scope to a network client.
    #[cfg(target_os="macos")]
    pub(super) fn installed_tls_hosts(inputs:&VerifiedInputs)->Result<Vec<String>,Error>{
        let system=super::macos::current_application_system().map_err(|_|Error::Unavailable)?;
        Self::tls_hosts_for_system(inputs,&system)
    }
    #[cfg(any(target_os="macos",test))]
    fn tls_hosts_for_system(inputs:&VerifiedInputs,system:&QualifiedSystem)->Result<Vec<String>,Error>{
        Self::select(inputs,system,Purpose::NativeTls).map(|scope|scope.native_tls_hosts())
    }
    fn select(inputs:&VerifiedInputs,system:&QualifiedSystem,purpose:Purpose)->Result<Self,Error>{
        inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map_err(|_|Error::Unavailable)?;
        let policy:dlp::Policy=serde_json::from_value(inputs.policy().config.get("dlp").ok_or(Error::Unavailable)?.clone()).map_err(|_|Error::Policy)?;
        dlp::validate(&policy).map_err(|_|Error::Policy)?;
        let service_blocks=super::edition_native_service_blocks(inputs).map_err(|_|Error::Policy)?;
        let capture_tools=super::edition_native_capture_tools(inputs).map_err(|_|Error::Policy)?;
        let active=policy.inspection&&policy.rules.iter().any(|rule|rule.mode==dlp::Mode::Active&&!matches!(rule.consequence,dlp::Effect::Observe));
        let model_tools=if policy.inspection&&policy.native_inspection{super::edition_native_model_tools(inputs).map_err(|_|Error::Policy)?}else{BTreeSet::new()};
        // A page-only rule needs no native TLS identity. Keep all other route
        // requirements, including service restrictions independent of inspection.
        let requires_routes=active&&(purpose==Purpose::Network||policy.native_inspection);
        if !requires_routes&&model_tools.is_empty()&&service_blocks.is_empty()&&capture_tools.is_empty(){
            inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map_err(|_|Error::Unavailable)?;
            return Ok(Self{bindings:Vec::new()});
        }
        let catalogue=inputs.catalog().content.proxy_applications.as_ref().ok_or(Error::Unavailable)?;
        let mut base=BTreeMap::from([("device_id".to_owned(),inputs.device_id().to_owned())]);
        for key in ["group_id","organization_id"]{
            if let Some(value)=inputs.policy().config["dlp_context"][key].as_str(){
                if value.is_empty()||value.len()>256||value.chars().any(char::is_control){return Err(Error::Policy);}
                base.insert(key.into(),value.into());
            }
        }
        let mut bindings=Vec::new();let mut seen=BTreeSet::new();let(mut had_class,mut wanted)=(false,false);
        for app in &catalogue.applications{
            inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map_err(|_|Error::Unavailable)?;
            let Some((kind,provider))=class(app)else{continue;};had_class=true;
            // Service access is metadata-only and must survive content opt-outs.
            // Routing still grants neither OS provenance nor TLS authority.
            let service_block=kind==ApplicationKind::Native&&service_blocks.contains(&app.tool);
            let capture_needed=kind==ApplicationKind::Native&&capture_tools.contains(&app.tool);
            let inspection=policy.inspection&&(kind!=ApplicationKind::Native||policy.native_inspection);
            if !inspection&&!service_block&&!capture_needed{continue;}
            let model_needed=kind==ApplicationKind::Native&&model_tools.contains(&app.tool);
            let mut facts=base.clone();facts.insert("tool".into(),app.tool.clone());
            facts.insert("channel".into(),if kind==ApplicationKind::Native{"native"}else{"browser"}.into());
            for route in &app.routes{
                // Routing a request never substitutes for its complete codec or
                // final model decision, including an explicitly empty denylist.
                if !provider.is_empty()&&route.provider!=provider{continue;}
                facts.insert("provider".into(),route.provider.clone());
                let block=service_block||(inspection&&block(&policy,facts.clone())?);
                let codec=super::edition_inspection_codec(app,route);
                let capture=capture_needed&&codec.is_some_and(|codec|codec.capture_descriptor.is_some());
                if !block&&!model_needed&&!(inspection&&may_enforce(&policy,&facts)?)&&!capture{
                    wanted|=capture_needed;continue;
                }wanted=true;
                if ((route.codec!="deny-v1"||route.codec_revision!=1)||model_needed&&!block)&&codec.is_none(){return Err(Error::Unavailable);}
                for build in &app.builds{
                    if !build.systems.iter().any(|s|s.version==system.version&&s.build==system.build&&s.architecture==system.architecture){continue;}
                    for hash in &build.cdhashes{
                        if hash.len()!=40{return Err(Error::Policy);}
                        let mut cdhash=[0;20];for(i,byte)in cdhash.iter_mut().enumerate(){
                            let pair=hash.get(i*2..i*2+2).ok_or(Error::Policy)?;*byte=u8::from_str_radix(pair,16).map_err(|_|Error::Policy)?;
                        }
                        for host in &route.hosts{
                            if !(kind==ApplicationKind::Browser&&provider_host(&route.provider,host))&&!super::edition_application_host(app,&route.provider,host)&&!codec.is_some_and(|codec|codec.host==host&&codec.provider==route.provider){return Err(Error::Policy);}
                            let policy=ApplicationPolicy::new(&app.signing,build,system,cdhash).map_err(|_|Error::Policy)?;
                            if !seen.insert((policy.cdhash,host.clone())){return Err(Error::Policy);}
                            if bindings.len()==MAX_BINDINGS{return Err(Error::Limit);}
                            bindings.push(Binding{application_id:app.id.clone(),policy,host:host.clone(),block,inspection,capture,kind,facts:facts.clone(),codec});
                        }
                    }
                }
            }
        }
        inputs.remaining_at(Instant::now(),milvago_browser_agent::Timestamp::now()).map_err(|_|Error::Unavailable)?;
        if bindings.is_empty()&&(wanted||!had_class){return Err(Error::Unavailable);}
        Ok(Self{bindings})
    }
    pub(super) fn entries(&self)->impl Iterator<Item=([u8;20],&str)> {self.bindings.iter().map(|binding|(binding.policy.cdhash,binding.host.as_str()))}
    /// Provisioning targets only; this grants no application or flow authority.
    pub(super) fn native_tls_hosts(&self)->Vec<String>{
        self.bindings.iter().filter(|binding|binding.kind==ApplicationKind::Native&&!binding.block
            &&(binding.inspection||binding.capture)&&binding.codec.is_some_and(|codec|codec.host==binding.host))
            .map(|binding|binding.host.clone()).collect::<BTreeSet<_>>().into_iter().collect()
    }
    pub(super) fn binding(&self,hash:&[u8;20],host:&str)->Option<&Binding>{self.bindings.iter().find(|b|&b.policy.cdhash==hash&&b.host==host)}
}

#[cfg(test)]
pub(super) mod tests{
    use super::*;
    use serde_json::json;
    #[test]fn proxy_routing_tls_issuer_projection_excludes_browsers_blocks_and_unhandled_routes(){
        let inputs=installed(|_,_|{});let real=RoutingScope::from_system(inputs.verified(),&system()).unwrap();
        assert!(real.native_tls_hosts().is_empty(),"a qualified browser is not a native TLS provisioning target");
        for kind in 0..7{
            // This models projection only, not native application provenance.
            let inputs=installed(|_,_|{});let mut scope=RoutingScope::from_system(inputs.verified(),&system()).unwrap();
            let binding=&mut scope.bindings[0];binding.kind=ApplicationKind::Native;binding.block=false;binding.inspection=true;binding.capture=false;binding.host="ai.example.invalid".into();
            binding.codec=Some(super::super::codec::CompiledCodec{id:"synthetic-v1",revision:1,provider:"synthetic",host:"ai.example.invalid",model:|_|None,route:|_,_|Err(super::super::inspection::Error::Route),descriptor:b"synthetic",capture_descriptor:None,review_descriptor:None});
            match kind{0=>binding.kind=ApplicationKind::Browser,1=>binding.block=true,2=>binding.inspection=false,3=>binding.codec=None,
                4=>binding.host="other.example.invalid".into(),5=>{},_=>{binding.inspection=false;binding.capture=true;}}
            assert_eq!(scope.native_tls_hosts(),if kind>=5{vec!["ai.example.invalid".to_owned()]}else{vec![]});
        }
    }
    fn policy(condition:serde_json::Value,scope:serde_json::Value)->dlp::Policy{
        serde_json::from_value(json!({"schema_version":1,"domain":"endpoint","inspection":true,"native_inspection":true,"journal":false,"detectors":[],"rules":[{
            "id":"test-rule","revision":1,"name":"Test rule","mode":"active","priority":1,"condition":condition,"scope":scope,"consequence":{"action":"block"},"review":false,"message":""
        }]})).unwrap()
    }
    pub(in crate::proxy) fn installed(change:impl FnOnce(&mut serde_json::Value,&mut serde_json::Value))->super::super::policy::InstalledInputs{
        installed_state(change).0
    }
    pub(in crate::proxy) fn installed_state(change:impl FnOnce(&mut serde_json::Value,&mut serde_json::Value))->(super::super::policy::InstalledInputs,crate::State){
        use base64::{Engine,engine::general_purpose::STANDARD};
        let(mut state,pin,_)=super::super::policy::tests::fixture_template();
        let mut signed_policy=super::super::policy::tests::decoded(state.shadow_policy.as_ref().unwrap());
        signed_policy["config"]["dlp"]=serde_json::to_value(policy(json!({"op":"true"}),json!({"op":"true"}))).unwrap();
        let mut header=super::super::policy::tests::decoded(state.detection.envelope.as_ref().unwrap());
        let mut content:serde_json::Value=serde_json::from_slice(&STANDARD.decode(header["content"].as_str().unwrap()).unwrap()).unwrap();
        content["providers"][0]["id"]=json!("chatgpt");content["providers"][0]["domains"]=json!(["chatgpt.com"]);
        content["proxy_applications"]=json!({"schema":1,"applications":[{
            "id":"test-browser","kind":"browser","tool":"chrome","platform":"macos",
            "signing":{"origin":"developer_id","team_id":"EQHXZ8M8AV","identifier":"com.google.Chrome"},
            "builds":[{"bundle_version":"1.2.3","short_version":"1.2.3","cdhashes":["07".repeat(20)],"systems":[{"version":"26.1","build":"25B77","architecture":"arm64"}]}],
            "routes":[{"provider":"chatgpt","codec":"deny-v1","codec_revision":1,"hosts":["chatgpt.com"]}]
        }]});
        change(&mut signed_policy,&mut content);
        let raw=serde_json::to_vec(&content).unwrap();header["content_hash"]=json!(crate::sha256_hex(&raw));header["content"]=json!(STANDARD.encode(raw));header["min_engine"]["bridge"]=json!(if content["proxy_applications"]["schema"]==2{"0.9.0"}else{"0.8.0"});
        state.detection.content_hash=header["content_hash"].as_str().unwrap().into();state.detection.envelope=Some(super::super::policy::tests::signed(&header));
        state.shadow_policy=Some(super::super::policy::tests::signed(&signed_policy));
        #[cfg(feature="hybrid-channel")]
        let pin=if crate::hybrid::PIN.is_some(){
            let key=ed25519_dalek::SigningKey::from_bytes(&[81;32]);
            let policy=serde_json::from_value(signed_policy).unwrap();
            let catalog=state.detection.envelope.clone().unwrap();
            crate::browser_broker_tests::v5::apply(&mut state,&policy,&key,Some(&catalog));
            let mut pin=pin;
            pin.origin=state.server_url.trim_end_matches('/').to_owned();
            pin
        }else{pin};
        let inputs=super::super::policy::tests::installed_from(&state,&pin).unwrap();(inputs,state)
    }
    pub(in crate::proxy) fn system()->QualifiedSystem{QualifiedSystem{version:"26.1".into(),build:"25B77".into(),architecture:crate::detection::SystemArchitecture::Arm64}}
    #[test]fn proxy_routing_signed_scope_binds_compiled_vendor_build_host_and_complete_policy(){
        let inputs=installed(|_,_|{});let scope=RoutingScope::from_system(inputs.verified(),&system()).unwrap();
        let entries:Vec<_>=scope.entries().collect();assert!(entries==vec![([7;20],"chatgpt.com")]);
        assert!(scope.binding(&[7;20],"chatgpt.com").is_some());assert!(scope.binding(&[8;20],"chatgpt.com").is_none());assert!(scope.binding(&[7;20],"claude.ai").is_none());
        let mut other=system();other.build="25B78".into();assert!(RoutingScope::from_system(inputs.verified(),&other).is_err());
    }
    #[test]fn proxy_routing_signed_scope_never_turns_unknown_or_unsupported_inputs_into_deny_authority(){
        for variant in 0..6{
            let inputs=installed(|policy,content|match variant{
                0=>policy["config"]["dlp"]["inspection"]=json!(false),
                1=>policy["config"]["dlp"]["rules"][0]["condition"]=json!({"op":"upload"}),
                2=>policy["config"]["dlp"]["rules"][0]["scope"]=json!({"op":"eq","field":"model","value":"synthetic"}),
                3=>content["proxy_applications"]["applications"][0]["signing"]["team_id"]=json!("BBBBBBBBBB"),
                4=>content["proxy_applications"]["applications"][0]["routes"][0]["codec"]=json!("unimplemented-v1"),
                _=>content["proxy_applications"]["applications"][0]["routes"][0]["hosts"]=json!(["unrelated.example.invalid"]),
            });
            let result=RoutingScope::from_system(inputs.verified(),&system());
            match variant{
                0=>assert!(result.unwrap().entries().next().is_none()),
                1|2=>{let scope=result.unwrap();assert!(scope.binding(&[7;20],"chatgpt.com").is_some_and(|binding|!binding.block));},
                _=>assert!(result.is_err(),"variant{variant}"),
            }
        }
    }
    #[test]fn proxy_routing_signed_scope_refuses_the_whole_oversized_scope_instead_of_truncating(){
        let inputs=installed(|_,content|{
            let builds:Vec<_>=(0..9).map(|build|json!({"bundle_version":format!("1.2.{build}"),"short_version":format!("1.2.{build}"),
                "cdhashes":(1..=4).map(|hash|format!("{:040x}",build*4+hash)).collect::<Vec<_>>(),
                "systems":[{"version":"26.1","build":"25B77","architecture":"arm64"}]})).collect();
            content["proxy_applications"]["applications"][0]["builds"]=json!(builds);
        });
        assert!(matches!(RoutingScope::from_system(inputs.verified(),&system()),Err(Error::Limit)));
    }
    #[test]fn proxy_routing_static_block_requires_positive_scope_and_never_fabricates_unit_facts(){
        let facts=BTreeMap::from([("channel".into(),"browser".into()),("tool".into(),"chrome".into())]);
        let scope=json!({"op":"eq","field":"tool","value":"chrome"});
        assert!(block(&policy(json!({"op":"true"}),scope.clone()),facts.clone()).unwrap());
        for condition in [json!({"op":"upload"}),json!({"op":"eq","field":"model","value":"synthetic"}),json!({"op":"contains","field":"prompt","value":"private","ignore_case":false,"whole_word":false})]{
            assert!(!block(&policy(condition,scope.clone()),facts.clone()).unwrap());
        }
        assert!(!block(&policy(json!({"op":"true"}),json!({"op":"eq","field":"group_id","value":"missing"})),facts).unwrap());
    }
    #[test]fn proxy_routing_missing_unit_preserves_canonical_false_unknown_and_boolean_connectors(){
        let facts=BTreeMap::from([("channel".into(),"browser".into()),("tool".into(),"chrome".into()),("provider".into(),"chatgpt".into())]);
        let dynamic=json!({"op":"contains","field":"prompt","value":"secret","ignore_case":false,"whole_word":false});
        let no=json!({"op":"eq","field":"provider","value":"claude"});let yes=json!({"op":"true"});
        for(condition,needed,blocked)in[
            (json!({"op":"all","children":[no.clone(),dynamic.clone()]}),false,false),
            (json!({"op":"not","child":dynamic.clone()}),true,false),
            (json!({"op":"one","children":[yes.clone(),yes.clone(),dynamic.clone()]}),false,false),
            (json!({"op":"any","children":[no.clone(),dynamic.clone()]}),true,false),
            (json!({"op":"any","children":[yes.clone(),dynamic.clone()]}),true,true),
            (json!({"op":"not","child":{"op":"all","children":[no,dynamic]}}),true,true),
        ]{
            let policy=policy(condition,json!({"op":"true"}));
            assert_eq!(may_enforce(&policy,&facts).unwrap(),needed);assert_eq!(block(&policy,facts.clone()).unwrap(),blocked);
        }
    }
    #[test]fn proxy_routing_static_block_cannot_be_granted_by_simulation_warning_or_review(){
        let original=policy(json!({"op":"true"}),json!({"op":"true"}));
        for variant in 0..4{let mut policy=original.clone();match variant{
            0=>policy.rules[0].mode=dlp::Mode::Simulation,1=>policy.rules[0].mode=dlp::Mode::Disabled,
            2=>policy.rules[0].consequence=dlp::Effect::Warn,_=>policy.rules[0].review=true,
        }assert!(!block(&policy,BTreeMap::new()).unwrap());}
    }
    #[test]fn proxy_routing_page_only_tls_does_not_grant_network_routes(){
        for native in [false,true]{
            let inputs=installed(|policy,content|{
                policy["config"]["dlp"]["native_inspection"]=json!(native);
                content.as_object_mut().unwrap().remove("proxy_applications");
            });
            assert!(matches!(RoutingScope::from_system(inputs.verified(),&system()),Err(Error::Unavailable)));
            let hosts=RoutingScope::tls_hosts_for_system(inputs.verified(),&system());
            if native{assert_eq!(hosts,Err(Error::Unavailable));}else{assert_eq!(hosts,Ok(vec![]));}
        }
        let inputs=installed(|policy,_|policy["config"]["dlp"]["native_inspection"]=json!(false));
        assert_eq!(RoutingScope::tls_hosts_for_system(inputs.verified(),&system()),Ok(vec![]));
        assert_eq!(RoutingScope::from_system(inputs.verified(),&system()).unwrap().entries().count(),1);
        let expired=super::super::policy::tests::expired(inputs);
        assert_eq!(RoutingScope::tls_hosts_for_system(expired.verified(),&system()),Err(Error::Unavailable));
    }
    #[test]fn proxy_routing_empty_policy_does_not_require_an_application_catalogue(){
        for catalogue in [false,true]{
            let inputs=installed(|policy,content|{
                policy["config"]["dlp"]["rules"]=json!([]);
                if !catalogue{content.as_object_mut().unwrap().remove("proxy_applications");}
            });
            assert_eq!(RoutingScope::from_system(inputs.verified(),&system()).unwrap().entries().count(),0);
        }
    }

}
