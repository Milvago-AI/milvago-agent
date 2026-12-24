//! Synthetic opaque observations test projection policy, never Apple signatures
//! or compiler/source/signer custody. Production has no such constructors.
use super::*;
use serde_json::{Value,json};
const TEAM:&str="AAAAAAAAAA";
const RELEASE:&str="9.99.1";
const EXPIRY:&str="2099-12-31T23:59:59Z";
fn composite(c:&RuntimeReleaseContext,flow:&SignedProviderBundleBuildObservation,hashes:[u8;3])->SignedApplicationBundleBuildObservation{
    composite_selected(c,flow,hashes,match c.architecture{Architecture::Arm64=>21,Architecture::Intel64=>22})
}
fn composite_selected(c:&RuntimeReleaseContext,flow:&SignedProviderBundleBuildObservation,hashes:[u8;3],selected:u8)->SignedApplicationBundleBuildObservation{
    let mut values=flow.runtime_agent_pins().unwrap();values.sort();
    let pins=serde_json::to_vec(&json!({"schema":1,"edition":c.edition_name(),"release":c.release,"team_id":c.team,"agent_cdhashes":values})).unwrap();
    let safari=ExpectedSafariBundle::new(c.edition,&c.team,&c.release,&c.source,&[c.architecture],part(16384,51),part(128,52),part(128,53),std::array::from_fn(|i|part(128,54+i as u8)),&pins).unwrap();
    let unsigned_safari=ExpectedUnsignedSafariBundle::new(part(8192,151),part(128,52),std::array::from_fn(|i|part(128,54+i as u8))).unwrap();
    let expected=ExpectedApplicationBundle::new(c.edition,&c.team,&c.release,&c.source,&[c.architecture],part(32768,82),part(128,83),part(128,84),part(128,85),std::array::from_fn(|i|part(128,86+i as u8)),safari,provider::runtime_fixture_expected(flow),ExpectedApplicationAgentPins::new(c.edition,&c.team,&c.release,&c.source,c.architecture,[selected;20]).unwrap()).unwrap();
    let unsigned=ExpectedUnsignedApplicationBundle::new(part(16384,182),part(128,83),part(128,84),std::array::from_fn(|i|part(128,86+i as u8)),unsigned_safari,flow.unsigned().clone()).unwrap();
    application::runtime_fixture(&expected,&unsigned,hashes)
}
#[test]fn application_runtime_projection_has_distinct_domain_complete_roles_and_selected_real_agent(){
    for ed in [Edition::Community,Edition::Commercial]{for arch in [Architecture::Arm64,Architecture::Intel64]{
        let f=Fixture::new(ed,arch);let app=composite(&f.context,&f.flow,[26,27,25]);let result=prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&f.flow,&app).unwrap();
        let value:Value=serde_json::from_slice(result.canonical_payload()).unwrap();let old:Value=serde_json::from_slice(f.run().unwrap().canonical_payload()).unwrap();
        assert_eq!(value["schema"],2);assert_eq!(value["agent"],old["agent"]);assert_eq!(value["helpers"],old["helpers"]);assert_eq!(value["architectures"],json!([arch.target()]));
        assert_eq!(value["agent_cdhashes"],json!([hex(&[21;20]),hex(&[22;20])]));
        assert_eq!(value["application"],json!({"app":{"bytes":32768,"cdhashes":[hex(&[26;20])],"sha256":hex(&[82;32])},"safari":{"bytes":16384,"cdhashes":[hex(&[27;20])],"sha256":hex(&[51;32])}}));
        assert_eq!(result.signing_message(),[APPLICATION_DOMAIN,result.canonical_payload()].concat());assert_ne!(result.signing_message(),[DOMAIN,result.canonical_payload()].concat());
        assert_eq!(result.architecture(),arch);assert_eq!(serde_json::to_vec(&value).unwrap(),result.canonical_payload());assert!(result.canonical_payload().len()<=8192);
        assert_eq!(old["schema"],1);assert!(old.get("application").is_none()&&old.get("agent_cdhashes").is_none());
    }}
}
#[test]fn application_runtime_projection_requires_each_signed_provider_capture_to_match_nested(){
    let f=Fixture::new(Edition::Community,Architecture::Arm64);let app=composite(&f.context,&f.flow,[26,27,25]);
    prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&f.flow,&app).unwrap();
    for which in 0..10{let changed=provider::runtime_fixture_changed(&f.flow,which);assert_eq!(prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&changed,&app).err(),Some(Error::Snapshot),"capture{which}");}
}
#[test]fn application_runtime_projection_requires_unsigned_and_native_signing_provider_correspondence(){
    let f=Fixture::new(Edition::Community,Architecture::Arm64);let app=composite(&f.context,&f.flow,[26,27,25]);
    for which in 10..15{let changed=provider::runtime_fixture_changed(&f.flow,which);assert_eq!(prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&changed,&app).err(),Some(Error::Snapshot),"unsigned/signing{which}");}
}
#[test]fn application_runtime_projection_requires_library_validation_for_app_and_safari(){
    let f=Fixture::new(Edition::Community,Architecture::Arm64);
    for role in 0..2{for flags in [0x10000,0x2000,0x12002]{let mut app=composite(&f.context,&f.flow,[26,27,25]);application::set_runtime_fixture_flags(&mut app,role,flags);
        assert_eq!(prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&f.flow,&app).err(),Some(Error::Signature));}}
}
#[test]fn application_runtime_projection_refuses_app_safari_or_agent_helper_cdhash_aliases(){
    let f=Fixture::new(Edition::Community,Architecture::Arm64);
    for hashes in [[21,27,25],[22,27,25],[23,27,25],[24,27,25],[25,27,25],[26,21,25],[26,22,25],[26,23,25],[26,24,25],[26,25,25],[26,26,25]]{
        let app=composite(&f.context,&f.flow,hashes);assert_eq!(prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&f.flow,&app).err(),Some(Error::Signature));}
}
#[test]fn application_runtime_projection_refuses_coherent_foreign_pin_union_in_both_children(){
    let f=Fixture::new(Edition::Community,Architecture::Arm64);
    for(pins,selected)in [(&[21][..],21),(&[22][..],22),(&[21,22,28][..],21),(&[21,28][..],21),(&[20,22][..],22)]{
        let flow=provider(&f.context,Architecture::Arm64,pins,25);let app=composite_selected(&f.context,&flow,[26,27,25],selected);
        assert_eq!(prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&flow,&app).err(),Some(Error::Metadata));}
}
#[test]fn application_runtime_projection_binds_composite_to_same_context_and_thin_architecture(){
    let f=Fixture::new(Edition::Community,Architecture::Arm64);
    for which in 0..5{let mut c=f.context.clone();match which{0=>c.edition=Edition::Commercial,1=>c.team="BBBBBBBBBB".into(),2=>c.release="9.99.2".into(),3=>c.source=hex(&[99;32]),_=>c.architecture=Architecture::Intel64};
        let flow=provider(&c,c.architecture,&[21,22],25);let app=composite(&c,&flow,[26,27,25]);
        assert!(prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&f.flow,&app).is_err(),"context{which}");}
}
fn part(bytes:u64,n:u8)->CapturedReviewPart{CapturedReviewPart::new(bytes,&hex(&[n;32])).unwrap()}
fn context(edition:Edition,architecture:Architecture)->RuntimeReleaseContext{RuntimeReleaseContext::new(edition,TEAM,RELEASE,&hex(&[17;32]),architecture,EXPIRY).unwrap()}
#[test]fn runtime_release_projection_retains_factory_runtime_only_observations_without_install_authority(){
    let e=ExpectedAgent::new(Edition::Community,TEAM,RELEASE,&hex(&[17;32]),"milvago-browser-agent",true,&[Architecture::Arm64],4096,&hex(&[31;32])).unwrap();
    let facts=super::super::tests::facts(&e);assert_eq!(facts.slices[0].flags,0x10000);let observed=admit(&e,facts).unwrap();assert_eq!(observed.architectures()[0].signing_flags(),0x10000);
}
fn agent(context:&RuntimeReleaseContext,architecture:Architecture,binary:&str,proxy:bool,team:&str,hash:u8)->SignedAgentBuildObservation{
    let size=if architecture==Architecture::Arm64{4096}else{8192};let digest=if architecture==Architecture::Arm64{31}else{32};
    let expected=ExpectedAgent::new(context.edition,team,&context.release,&context.source,binary,proxy,&[architecture],size,&hex(&[digest;32])).unwrap();
    correspondence::runtime_fixture(&expected,&ExpectedUnsignedAgent::new(2048,&hex(&[digest+80;32])).unwrap(),hash)
}
fn verifier(context:&RuntimeReleaseContext,architecture:Architecture,hash:u8)->SignedVerifierBuildObservation{
    let e=ExpectedVerifier::new(context.edition,&context.team,&context.release,&context.source,&[architecture],4096,&hex(&[33;32])).unwrap();
    verifier::runtime_fixture(&e,&ExpectedUnsignedVerifier::new(2048,&hex(&[113;32])).unwrap(),hash)
}
#[derive(Default)]
struct ReviewChange{bytes:bool,sha:bool,unsigned_bytes:bool,unsigned_sha:bool,algorithm:bool}
fn review(context:&RuntimeReleaseContext,architecture:Architecture,review_hash:u8,verifier_hash:u8,change:ReviewChange)->SignedReviewBundleBuildObservation{
    let e=ExpectedReviewBundle::new(context.edition,&context.team,&context.release,&context.source,&[architecture],part(8192,34),part(if change.bytes{4097}else{4096},if change.sha{99}else{33}),part(128,35),part(128,36)).unwrap();
    let u=ExpectedUnsignedReviewBundle::new(part(4096,114),part(if change.unsigned_bytes{2049}else{2048},if change.unsigned_sha{99}else{113}),part(128,35)).unwrap();
    review::runtime_fixture(&e,&u,review_hash,verifier_hash,if change.algorithm{4}else{2})
}
fn provider(context:&RuntimeReleaseContext,architecture:Architecture,pins:&[u8],hash:u8)->SignedProviderBundleBuildObservation{
    let pins=serde_json::to_vec(&json!({"schema":1,"edition":context.edition_name(),"team_id":context.team,"release":context.release,"agent":{"cdhashes":pins.iter().map(|n|hex(&[*n;20])).collect::<Vec<_>>()}})).unwrap();
    let e=ExpectedProviderBundle::new(context.edition,&context.team,&context.release,&context.source,&[architecture],part(4096,37),part(128,38),part(pins.len()as u64,39),&pins,part(128,40),part(128,41),std::array::from_fn(|i|part(128,42+i as u8))).unwrap();
    let u=ExpectedUnsignedProviderBundle::new(part(2048,117),part(128,38),part(pins.len()as u64,39),part(128,40),std::array::from_fn(|i|part(128,42+i as u8))).unwrap();
    provider::runtime_fixture(&e,&u,hash)
}
struct Fixture{context:RuntimeReleaseContext,agents:Vec<SignedAgentBuildObservation>,verifier:SignedVerifierBuildObservation,review:SignedReviewBundleBuildObservation,flow:SignedProviderBundleBuildObservation}
impl Fixture{
    fn new(edition:Edition,architecture:Architecture)->Self{
        let c=context(edition,architecture);let agents=vec![agent(&c,Architecture::Arm64,c.agent_binary(),true,TEAM,21),agent(&c,Architecture::Intel64,c.agent_binary(),true,TEAM,22)];
        let v=verifier(&c,architecture,23);let r=review(&c,architecture,24,23,ReviewChange::default());let p=provider(&c,architecture,&[21,22],25);Self{context:c,agents,verifier:v,review:r,flow:p}
    }
    fn run(&self)->Result<RuntimeReleaseSigningRequest,Error>{prepare_runtime_release(&self.context,&self.agents,&self.verifier,&self.review,&self.flow)}
}
#[test]fn runtime_release_projection_requires_existing_peer_flags_for_every_measured_role(){
    for role in 0..6{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);f.run().unwrap();match role{
        0|1=>correspondence::set_runtime_fixture_flags(&mut f.agents[role],0x10000),
        2=>verifier::set_runtime_fixture_flags(&mut f.verifier,0x10000),
        3|4=>review::set_runtime_fixture_flags(&mut f.review,role==4,0x10000),
        _=>provider::set_runtime_fixture_flags(&mut f.flow,0x10000),
    }assert_eq!(f.run().err(),Some(Error::Signature),"runtime request admitted incompatible peer flags for role{role}");}
}
#[test]fn runtime_release_projection_matches_root_wire_schema_and_selects_one_real_measurement(){
    for edition in [Edition::Community,Edition::Commercial]{for architecture in [Architecture::Arm64,Architecture::Intel64]{
        let f=Fixture::new(edition,architecture);let result=f.run().unwrap();let payload:Value=serde_json::from_slice(result.canonical_payload()).unwrap();
        let signed=f.agents.iter().find(|a|a.signed().architectures()[0].architecture()==architecture).unwrap().signed();
        assert_eq!(payload,json!({"agent":{"bytes":signed.bytes(),"sha256":hex(signed.sha256()),"cdhashes":[hex(signed.architectures()[0].cdhash())]},"architectures":[architecture.target()],"edition":f.context.edition_name(),"expires_at":EXPIRY,"helpers":{"flow":{"bytes":4096,"sha256":hex(&[37;32]),"cdhashes":[hex(&[25;20])]},"review":{"bytes":8192,"sha256":hex(&[34;32]),"cdhashes":[hex(&[24;20])]},"verifier":{"bytes":4096,"sha256":hex(&[33;32]),"cdhashes":[hex(&[23;20])]}},"kind":"macos-runtime-release","platform":"macos","release":RELEASE,"schema":1,"source_sha256":hex(&[17;32]),"team_id":TEAM}));
        assert_eq!(serde_json::to_vec(&payload).unwrap(),result.canonical_payload());assert_eq!(result.architecture(),architecture);
        assert_eq!(result.signing_message(),[DOMAIN,result.canonical_payload()].concat());assert!(result.canonical_payload().len()<8192);
    }}
}
#[test]fn runtime_release_projection_agent_order_and_provider_pin_order_do_not_change_output(){let mut f=Fixture::new(Edition::Community,Architecture::Arm64);let first=f.run().unwrap().payload;f.agents.reverse();f.flow=provider(&f.context,Architecture::Arm64,&[22,21],25);assert_eq!(first,f.run().unwrap().payload);}
#[test]fn runtime_release_projection_requires_both_real_agent_architectures(){for count in [0,1,3]{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);if count<2{f.agents.truncate(count);}else{f.agents.push(agent(&f.context,Architecture::Arm64,f.context.agent_binary(),true,TEAM,26));}assert!(f.run().is_err());}let mut f=Fixture::new(Edition::Community,Architecture::Arm64);f.agents[1]=agent(&f.context,Architecture::Arm64,f.context.agent_binary(),true,TEAM,22);assert!(f.run().is_err());}
#[test]fn runtime_release_projection_checks_unselected_agent_context_binary_and_proxy_profile(){for which in 0..3{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);f.agents[1]=agent(&f.context,Architecture::Intel64,if which==0{"other-agent"}else{f.context.agent_binary()},which!=1,if which==2{"BBBBBBBBBB"}else{TEAM},22);assert!(f.run().is_err());}}
#[test]fn runtime_release_projection_all_roles_bind_the_same_declared_context(){let f=Fixture::new(Edition::Community,Architecture::Arm64);for which in 0..4{let mut c=f.context.clone();match which{0=>c.edition=Edition::Commercial,1=>c.team="BBBBBBBBBB".into(),2=>c.release="9.99.2".into(),_=>c.source=hex(&[18;32])};assert!(prepare_runtime_release(&c,&f.agents,&f.verifier,&f.review,&f.flow).is_err());}}
#[test]fn runtime_release_projection_isolated_foreign_helpers_are_refused_with_original_agents(){
    for helper in 0..3{for field in 0..4{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);f.run().unwrap();let mut foreign=f.context.clone();match field{0=>foreign.edition=Edition::Commercial,1=>foreign.team="BBBBBBBBBB".into(),2=>foreign.release="9.99.2".into(),_=>foreign.source=hex(&[18;32])};
        match helper{0=>f.verifier=verifier(&foreign,Architecture::Arm64,23),1=>f.review=review(&foreign,Architecture::Arm64,24,23,ReviewChange::default()),_=>f.flow=provider(&foreign,Architecture::Arm64,&[21,22],25)}
        assert_eq!(f.run().err(),Some(Error::Metadata),"{helper}/{field}");
        match helper{0=>f.verifier=verifier(&f.context,Architecture::Arm64,23),1=>f.review=review(&f.context,Architecture::Arm64,24,23,ReviewChange::default()),_=>f.flow=provider(&f.context,Architecture::Arm64,&[21,22],25)}f.run().unwrap();
    }}
}
#[test]fn runtime_release_projection_refuses_mixed_role_architectures(){for which in 0..3{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);match which{0=>f.verifier=verifier(&f.context,Architecture::Intel64,23),1=>f.review=review(&f.context,Architecture::Intel64,24,23,ReviewChange::default()),_=>f.flow=provider(&f.context,Architecture::Intel64,&[21,22],25)};assert!(f.run().is_err());}}
#[test]fn runtime_release_projection_nested_verifier_requires_signed_and_unsigned_exact_correspondence(){for which in 0..6{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);let mut change=ReviewChange::default();match which{0=>change.bytes=true,1=>change.sha=true,2=>change.unsigned_bytes=true,3=>change.unsigned_sha=true,4=>change.algorithm=true,_=>{}}f.review=review(&f.context,Architecture::Arm64,24,if which==5{26}else{23},change);assert!(f.run().is_err());f.review=review(&f.context,Architecture::Arm64,24,23,ReviewChange::default());f.run().unwrap();}}
#[test]fn runtime_release_projection_provider_pin_union_is_exact_and_observed(){for pins in [&[21][..],&[22][..],&[21,22,26][..],&[21,26][..]]{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);f.flow=provider(&f.context,Architecture::Arm64,pins,25);assert!(f.run().is_err());f.flow=provider(&f.context,Architecture::Arm64,&[21,22],25);f.run().unwrap();}}
#[test]fn runtime_release_projection_distinct_roles_and_agent_architectures_cannot_share_cdhash(){for which in 0..4{let mut f=Fixture::new(Edition::Community,Architecture::Arm64);match which{0=>f.agents[1]=agent(&f.context,Architecture::Intel64,f.context.agent_binary(),true,TEAM,21),1=>{f.verifier=verifier(&f.context,Architecture::Arm64,21);f.review=review(&f.context,Architecture::Arm64,24,21,ReviewChange::default());},2=>f.review=review(&f.context,Architecture::Arm64,23,23,ReviewChange::default()),_=>f.flow=provider(&f.context,Architecture::Arm64,&[21,22],24)};assert!(f.run().is_err());}}
#[test]fn runtime_release_projection_context_rejects_noncanonical_or_unbounded_inputs(){for (team,release,source)in[("short",RELEASE,hex(&[17;32])),(TEAM,"09.99.1",hex(&[17;32])),(TEAM,RELEASE,"00".repeat(32)),(TEAM,RELEASE,"FF".repeat(32))]{assert!(RuntimeReleaseContext::new(Edition::Community,team,release,&source,Architecture::Arm64,EXPIRY).is_err());}}
#[test]fn runtime_release_projection_expiry_is_closed_calendar_not_a_freshness_assertion(){
    for bad in ["", "2026-11-09T00:00:00+00:00","2026-11-09T00:00:00.0Z","2026-11-09T00:00:60Z","2026-11-09T24:00:00Z","2026-11-09T00:60:00Z","2026-00-09T00:00:00Z","2026-11-00T00:00:00Z","2026-11-31T00:00:00Z","2026-02-29T00:00:00Z","2100-02-29T00:00:00Z","+2026-11-09T00:00:00Z","image"]{assert!(RuntimeReleaseContext::new(Edition::Community,TEAM,RELEASE,&hex(&[17;32]),Architecture::Arm64,bad).is_err(),"{bad}");}
    for valid in ["2000-02-29T00:00:00Z","2024-02-29T23:59:59Z","0000-01-01T00:00:00Z",EXPIRY]{RuntimeReleaseContext::new(Edition::Community,TEAM,RELEASE,&hex(&[17;32]),Architecture::Arm64,valid).unwrap();}
}

#[test]fn application_runtime_projection_refuses_other_legitimate_union_member_as_selected_agent(){
    for edition in [Edition::Community,Edition::Commercial]{for arch in [Architecture::Arm64,Architecture::Intel64]{let f=Fixture::new(edition,arch);let wrong=match arch{Architecture::Arm64=>22,Architecture::Intel64=>21};let app=composite_selected(&f.context,&f.flow,[26,27,25],wrong);assert_eq!(prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&f.flow,&app).err(),Some(Error::Metadata));let good=composite(&f.context,&f.flow,[26,27,25]);prepare_application_runtime_release(&f.context,&f.agents,&f.verifier,&f.review,&f.flow,&good).unwrap();}}
}
