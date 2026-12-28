use milvago_macos_artifact_identity::{Architecture,Edition,Error,ExpectedAgent,ExpectedUnsignedAgent,hex,inspect,inspect_build,ExpectedVerifier,ExpectedUnsignedVerifier,inspect_verifier,inspect_verifier_build,CapturedReviewPart,ExpectedReviewBundle,inspect_review_bundle,ExpectedUnsignedReviewBundle,inspect_review_bundle_build,ExpectedProviderBundle,inspect_provider_bundle,ExpectedUnsignedProviderBundle,inspect_provider_bundle_build};
use milvago_macos_artifact_identity::{ExpectedSafariBundle,inspect_safari_bundle,SAFARI_RESOURCES,SAFARI_RESOURCE_COUNT,ExpectedUnsignedSafariBundle,inspect_safari_bundle_build};
use milvago_macos_artifact_identity::{ExpectedApplicationBundle,inspect_application_bundle,ExpectedUnsignedApplicationBundle,inspect_application_bundle_build,ExpectedApplicationAgentPins};
use serde::Deserialize;
use serde_json::json;
use std::{io::{self,Read},path::Path};
mod runtime_release_cli;
mod application_agent_cli;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{#[serde(default,deserialize_with="present_role")]role:Option<Role>,schema:u32,edition:String,team_id:String,release:String,source_sha256:String,binary:String,portable_proxy:bool,architectures:Vec<String>,artifact:String,artifact_bytes:u64,artifact_sha256:String,
    #[serde(default,deserialize_with="present_build")]
    build_input:Option<BuildInput>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BuildInput{artifact:String,artifact_bytes:u64,artifact_sha256:String}
#[derive(Deserialize,Clone,Copy)]
#[serde(rename_all="kebab-case")]
enum Role{Agent,CodeVerifier}
fn present_role<'de,D:serde::Deserializer<'de>>(value:D)->Result<Option<Role>,D::Error>{Role::deserialize(value).map(Some)}
fn present_build<'de,D:serde::Deserializer<'de>>(value:D)->Result<Option<BuildInput>,D::Error>{BuildInput::deserialize(value).map(Some)}
#[derive(Deserialize)]
struct RoleProbe{#[serde(default)]role:Option<String>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundlePart{bytes:u64,sha256:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleRequest{schema:u32,role:String,edition:String,team_id:String,release:String,source_sha256:String,architectures:Vec<String>,artifact:String,review:BundlePart,verifier:BundlePart,info:BundlePart,resource_seal:BundlePart,#[serde(default,deserialize_with="present_bundle_build")]build_input:Option<BundleBuildInput>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleBuildInput{artifact:String,review:BundlePart,verifier:BundlePart,info:BundlePart}
fn present_bundle_build<'de,D:serde::Deserializer<'de>>(value:D)->Result<Option<BundleBuildInput>,D::Error>{BundleBuildInput::deserialize(value).map(Some)}
fn bundle_part(value:&BundlePart)->Result<CapturedReviewPart,Error>{CapturedReviewPart::new(value.bytes,&value.sha256)}
fn execute_bundle(bytes:&[u8])->Result<serde_json::Value,Error>{
    let value:BundleRequest=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    if value.schema!=1||value.role!="review-bundle"{return Err(Error::Expected);}
    let architectures=value.architectures.iter().map(|v|Architecture::parse(v)).collect::<Result<Vec<_>,_>>()?;
    let expected=ExpectedReviewBundle::new(edition(&value.edition)?,&value.team_id,&value.release,&value.source_sha256,&architectures,bundle_part(&value.review)?,bundle_part(&value.verifier)?,bundle_part(&value.info)?,bundle_part(&value.resource_seal)?)?;
    let build=if let Some(input)=value.build_input.as_ref(){
        let unsigned=ExpectedUnsignedReviewBundle::new(bundle_part(&input.review)?,bundle_part(&input.verifier)?,bundle_part(&input.info)?)?;
        Some(inspect_review_bundle_build(&expected,&unsigned,Path::new(&input.artifact),Path::new(&value.artifact))?)
    }else{None};
    let single=if build.is_none(){Some(inspect_review_bundle(&expected,Path::new(&value.artifact))?)}else{None};
    let result=build.as_ref().map(|item|item.signed()).or(single.as_ref()).ok_or(Error::Expected)?;
    if !result.matches(&expected){return Err(Error::Expected);}
    let arches=|values:&[milvago_macos_artifact_identity::ArchitectureHash]|values.iter().map(|item|json!({"target":item.architecture().target(),"digest_algorithm":item.digest_algorithm(),"cdhash":hex(item.cdhash())})).collect::<Vec<_>>();
    Ok(json!({"status":if build.is_some(){"observed_signed_review_bundle_build_delta"}else{"observed_signed_review_bundle"},"kind":"offline-signed-review-bundle-observation","role":"review-bundle",
        "edition":value.edition,"team_id":value.team_id,"release":value.release,"declared_source_reference":value.source_sha256,
        "review":{"bytes":value.review.bytes,"sha256":value.review.sha256,"architectures":arches(result.review_architectures())},
        "verifier":{"bytes":value.verifier.bytes,"sha256":value.verifier.sha256,"architectures":arches(result.verifier_architectures())},
        "info":{"bytes":result.info().bytes(),"sha256":hex(result.info().sha256())},"resource_seal":{"bytes":result.resource_seal().bytes(),"sha256":hex(result.resource_seal().sha256())},
        "unsigned_capture":build.as_ref().map(|item|json!({"review":{"bytes":item.unsigned().review().bytes(),"sha256":hex(item.unsigned().review().sha256())},"verifier":{"bytes":item.unsigned().verifier().bytes(),"sha256":hex(item.unsigned().verifier().sha256())},"info":{"bytes":item.unsigned().info().bytes(),"sha256":hex(item.unsigned().info().sha256())}})),
        "build_to_signed_byte_correspondence_verified":build.is_some(),"source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,
        "installable":false,"revocation_fresh":false,"notarization_verified":false,"native_runtime_qualified":false}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderRequest{schema:u32,role:String,edition:String,team_id:String,release:String,source_sha256:String,architectures:Vec<String>,artifact:String,executable:BundlePart,info:BundlePart,pins:BundlePart,agent_pins:String,provisioning_profile:BundlePart,resource_seal:BundlePart,locales:[BundlePart;4],#[serde(default,deserialize_with="present_provider_build")]build_input:Option<ProviderBuildInput>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProviderBuildInput{artifact:String,executable:BundlePart,info:BundlePart,pins:BundlePart,provisioning_profile:BundlePart,locales:[BundlePart;4]}
fn present_provider_build<'de,D:serde::Deserializer<'de>>(value:D)->Result<Option<ProviderBuildInput>,D::Error>{ProviderBuildInput::deserialize(value).map(Some)}
fn execute_provider(bytes:&[u8])->Result<serde_json::Value,Error>{
    let value:ProviderRequest=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    if value.schema!=1||value.role!="network-provider-bundle"{return Err(Error::Expected);}
    let architectures=value.architectures.iter().map(|v|Architecture::parse(v)).collect::<Result<Vec<_>,_>>()?;
    let parts=value.locales.iter().map(bundle_part).collect::<Result<Vec<_>,_>>()?;
    let locales:[CapturedReviewPart;4]=parts.try_into().map_err(|_|Error::Expected)?;
    let expected=ExpectedProviderBundle::new(edition(&value.edition)?,&value.team_id,&value.release,&value.source_sha256,&architectures,
        bundle_part(&value.executable)?,bundle_part(&value.info)?,bundle_part(&value.pins)?,value.agent_pins.as_bytes(),bundle_part(&value.provisioning_profile)?,bundle_part(&value.resource_seal)?,locales)?;
    let build=if let Some(input)=value.build_input.as_ref(){
        let parts=input.locales.iter().map(bundle_part).collect::<Result<Vec<_>,_>>()?;
        let locales:[CapturedReviewPart;4]=parts.try_into().map_err(|_|Error::Expected)?;
        let unsigned=ExpectedUnsignedProviderBundle::new(bundle_part(&input.executable)?,bundle_part(&input.info)?,bundle_part(&input.pins)?,bundle_part(&input.provisioning_profile)?,locales)?;
        Some(inspect_provider_bundle_build(&expected,&unsigned,Path::new(&input.artifact),Path::new(&value.artifact))?)
    }else{None};
    let single=if build.is_none(){Some(inspect_provider_bundle(&expected,Path::new(&value.artifact))?)}else{None};
    let result=build.as_ref().map(|item|item.signed()).or(single.as_ref()).ok_or(Error::Expected)?;
    if !result.matches(&expected){return Err(Error::Expected);}
    let part=|p:&CapturedReviewPart|json!({"bytes":p.bytes(),"sha256":hex(p.sha256())});
    Ok(json!({"status":if build.is_some(){"observed_signed_network_provider_bundle_build_delta"}else{"observed_signed_network_provider_bundle"},"kind":"offline-signed-network-provider-observation","role":"network-provider-bundle",
        "edition":value.edition,"team_id":value.team_id,"release":value.release,"declared_source_reference":value.source_sha256,
        "executable":{"bytes":result.executable_bytes(),"sha256":hex(result.executable_sha256()),"architectures":result.architectures().iter().map(|p|json!({"target":p.architecture().target(),"digest_algorithm":p.digest_algorithm(),"cdhash":hex(p.cdhash())})).collect::<Vec<_>>()},
        "info":part(result.info()),"pins":part(result.pins()),"provisioning_profile":part(result.provisioning_profile()),"resource_seal":part(result.resource_seal()),"locales":result.locales().iter().map(part).collect::<Vec<_>>(),
        "unsigned_capture":build.as_ref().map(|item|json!({"executable":part(item.unsigned().executable()),"info":part(item.unsigned().info()),"pins":part(item.unsigned().pins()),"provisioning_profile":part(item.unsigned().provisioning_profile()),"locales":item.unsigned().locales().iter().map(part).collect::<Vec<_>>()})),
        "profile_authorization_verified":false,"build_to_signed_byte_correspondence_verified":build.is_some(),"source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,
        "installable":false,"revocation_fresh":false,"notarization_verified":false,"native_runtime_qualified":false}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SafariRequest{schema:u32,role:String,edition:String,team_id:String,release:String,source_sha256:String,architectures:Vec<String>,artifact:String,executable:BundlePart,info:BundlePart,resource_seal:BundlePart,resources:Vec<BundlePart>,agent_pins:String,#[serde(default,deserialize_with="present_safari_build")]build_input:Option<SafariBuildInput>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SafariBuildInput{artifact:String,executable:BundlePart,info:BundlePart,resources:Vec<BundlePart>}
fn present_safari_build<'de,D:serde::Deserializer<'de>>(value:D)->Result<Option<SafariBuildInput>,D::Error>{SafariBuildInput::deserialize(value).map(Some)}
fn execute_safari(bytes:&[u8])->Result<serde_json::Value,Error>{
    let value:SafariRequest=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    if value.schema!=1||value.role!="safari-bundle"{return Err(Error::Expected);}
    let architectures=value.architectures.iter().map(|v|Architecture::parse(v)).collect::<Result<Vec<_>,_>>()?;
    let parts=value.resources.iter().map(bundle_part).collect::<Result<Vec<_>,_>>()?;
    let resources:[CapturedReviewPart;SAFARI_RESOURCE_COUNT]=parts.try_into().map_err(|_|Error::Expected)?;
    let expected=ExpectedSafariBundle::new(edition(&value.edition)?,&value.team_id,&value.release,&value.source_sha256,&architectures,
        bundle_part(&value.executable)?,bundle_part(&value.info)?,bundle_part(&value.resource_seal)?,resources,value.agent_pins.as_bytes())?;
    let build=if let Some(input)=value.build_input.as_ref(){
        let parts=input.resources.iter().map(bundle_part).collect::<Result<Vec<_>,_>>()?;
        let unsigned=ExpectedUnsignedSafariBundle::new(bundle_part(&input.executable)?,bundle_part(&input.info)?,parts.try_into().map_err(|_|Error::Expected)?)?;
        Some(inspect_safari_bundle_build(&expected,&unsigned,Path::new(&input.artifact),Path::new(&value.artifact))?)
    }else{None};
    let single=if build.is_none(){Some(inspect_safari_bundle(&expected,Path::new(&value.artifact))?)}else{None};
    let result=build.as_ref().map(|item|item.signed()).or(single.as_ref()).ok_or(Error::Expected)?;
    if !result.matches(&expected){return Err(Error::Expected);}
    let part=|p:&CapturedReviewPart|json!({"bytes":p.bytes(),"sha256":hex(p.sha256())});
    Ok(json!({"status":if build.is_some(){"observed_signed_safari_bundle_build_delta"}else{"observed_signed_safari_bundle"},"kind":"offline-signed-safari-bundle-observation","role":"safari-bundle",
        "edition":value.edition,"team_id":value.team_id,"release":value.release,"declared_source_reference":value.source_sha256,
        "executable":{"bytes":result.executable_bytes(),"sha256":hex(result.executable_sha256()),"architectures":result.architectures().iter().map(|p|json!({"target":p.architecture().target(),"digest_algorithm":p.digest_algorithm(),"cdhash":hex(p.cdhash())})).collect::<Vec<_>>()},
        "info":part(result.info()),"resource_seal":part(result.resource_seal()),"resources":SAFARI_RESOURCES.iter().zip(result.resources()).map(|(name,p)|json!({"name":name,"bytes":p.bytes(),"sha256":hex(p.sha256())})).collect::<Vec<_>>(),
        "compiled_agent_pins_compared":true,"agent_pins_authenticated":false,"signed_source_declaration_present":false,
        "unsigned_capture":build.as_ref().map(|item|json!({"executable":part(item.unsigned().executable()),"info":part(item.unsigned().info()),"resources":item.unsigned().resources().iter().map(part).collect::<Vec<_>>()})),
        "build_to_signed_byte_correspondence_verified":build.is_some(),"source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,
        "installable":false,"revocation_fresh":false,"notarization_verified":false,"native_runtime_qualified":false}))
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationSafari{executable:BundlePart,info:BundlePart,resource_seal:BundlePart,resources:Vec<BundlePart>,agent_pins:String}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationProvider{executable:BundlePart,info:BundlePart,pins:BundlePart,agent_pins:String,provisioning_profile:BundlePart,resource_seal:BundlePart,locales:[BundlePart;4]}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationRequest{schema:u32,role:String,edition:String,team_id:String,release:String,source_sha256:String,architectures:Vec<String>,artifact:String,executable:BundlePart,info:BundlePart,provisioning_profile:BundlePart,resource_seal:BundlePart,locales:[BundlePart;8],safari:ApplicationSafari,provider:ApplicationProvider,root_agent_pins:String,#[serde(default,deserialize_with="present_application_build")]build_input:Option<ApplicationBuildInput>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationUnsignedSafari{executable:BundlePart,info:BundlePart,resources:Vec<BundlePart>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationUnsignedProvider{executable:BundlePart,info:BundlePart,pins:BundlePart,provisioning_profile:BundlePart,locales:[BundlePart;4]}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationBuildInput{artifact:String,executable:BundlePart,info:BundlePart,provisioning_profile:BundlePart,locales:[BundlePart;8],safari:ApplicationUnsignedSafari,provider:ApplicationUnsignedProvider}
fn present_application_build<'de,D:serde::Deserializer<'de>>(value:D)->Result<Option<ApplicationBuildInput>,D::Error>{ApplicationBuildInput::deserialize(value).map(Some)}
fn prepare_application(v:&ApplicationRequest)->Result<(ExpectedApplicationBundle,Option<ExpectedUnsignedApplicationBundle>),Error>{
    if v.schema!=1||v.role!="application-bundle"{return Err(Error::Expected);}
    let arches=v.architectures.iter().map(|a|Architecture::parse(a)).collect::<Result<Vec<_>,_>>()?;
    if arches.len()!=1{return Err(Error::Expected);}
    if v.root_agent_pins.len()!=256||!v.root_agent_pins.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Expected);}
    let mut pin_bytes=[0u8;128];for(i,out)in pin_bytes.iter_mut().enumerate(){*out=u8::from_str_radix(&v.root_agent_pins[i*2..i*2+2],16).map_err(|_|Error::Expected)?;}
    let root_agent_pins=ExpectedApplicationAgentPins::parse(&pin_bytes)?;
    let parts=|p:&[BundlePart]|p.iter().map(bundle_part).collect::<Result<Vec<_>,_>>();
    let s=&v.safari;let p=&v.provider;
    let safari=ExpectedSafariBundle::new(edition(&v.edition)?,&v.team_id,&v.release,&v.source_sha256,&arches,bundle_part(&s.executable)?,bundle_part(&s.info)?,bundle_part(&s.resource_seal)?,parts(&s.resources)?.try_into().map_err(|_|Error::Expected)?,s.agent_pins.as_bytes())?;
    let provider=ExpectedProviderBundle::new(edition(&v.edition)?,&v.team_id,&v.release,&v.source_sha256,&arches,bundle_part(&p.executable)?,bundle_part(&p.info)?,bundle_part(&p.pins)?,p.agent_pins.as_bytes(),bundle_part(&p.provisioning_profile)?,bundle_part(&p.resource_seal)?,parts(&p.locales)?.try_into().map_err(|_|Error::Expected)?)?;
    let expected=ExpectedApplicationBundle::new(edition(&v.edition)?,&v.team_id,&v.release,&v.source_sha256,&arches,bundle_part(&v.executable)?,bundle_part(&v.info)?,bundle_part(&v.provisioning_profile)?,bundle_part(&v.resource_seal)?,parts(&v.locales)?.try_into().map_err(|_|Error::Expected)?,safari,provider,root_agent_pins)?;
    let unsigned=if let Some(input)=v.build_input.as_ref(){
        let s=&input.safari;let p=&input.provider;
        let safari=ExpectedUnsignedSafariBundle::new(bundle_part(&s.executable)?,bundle_part(&s.info)?,parts(&s.resources)?.try_into().map_err(|_|Error::Expected)?)?;
        let provider=ExpectedUnsignedProviderBundle::new(bundle_part(&p.executable)?,bundle_part(&p.info)?,bundle_part(&p.pins)?,bundle_part(&p.provisioning_profile)?,parts(&p.locales)?.try_into().map_err(|_|Error::Expected)?)?;
        let unsigned=ExpectedUnsignedApplicationBundle::new(bundle_part(&input.executable)?,bundle_part(&input.info)?,bundle_part(&input.provisioning_profile)?,parts(&input.locales)?.try_into().map_err(|_|Error::Expected)?,safari,provider)?;
        Some(unsigned)
    }else{None};
    Ok((expected,unsigned))
}
fn execute_application(bytes:&[u8])->Result<serde_json::Value,Error>{
    let v:ApplicationRequest=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    let(expected,unsigned)=prepare_application(&v)?;
    let build=if let Some(unsigned)=unsigned.as_ref(){
        let input=v.build_input.as_ref().ok_or(Error::Expected)?;
        Some(inspect_application_bundle_build(&expected,unsigned,Path::new(&input.artifact),Path::new(&v.artifact))?)
    }else{None};
    let single=if build.is_none(){Some(inspect_application_bundle(&expected,Path::new(&v.artifact))?)}else{None};
    let result=build.as_ref().map(|b|b.signed()).or(single.as_ref()).ok_or(Error::Expected)?;if !result.matches(&expected){return Err(Error::Expected);}
    let captured=|p:&CapturedReviewPart|json!({"bytes":p.bytes(),"sha256":hex(p.sha256())});
    let executable=|bytes:u64,hash:&[u8;32],arches:&[milvago_macos_artifact_identity::ArchitectureHash]|json!({"bytes":bytes,"sha256":hex(hash),"architectures":arches.iter().map(|a|json!({"target":a.architecture().target(),"digest_algorithm":a.digest_algorithm(),"cdhash":hex(a.cdhash())})).collect::<Vec<_>>()});
    let s=result.safari();let p=result.provider();
    Ok(json!({"status":if build.is_some(){"observed_signed_application_bundle_build_delta"}else{"observed_signed_application_bundle"},"kind":"offline-signed-application-bundle-observation","role":"application-bundle",
        "edition":v.edition,"team_id":v.team_id,"release":v.release,"declared_source_reference":v.source_sha256,
        "executable":executable(result.executable_bytes(),result.executable_sha256(),result.architectures()),"info":captured(result.info()),"provisioning_profile":captured(result.provisioning_profile()),"resource_seal":captured(result.resource_seal()),"locales":result.locales().iter().map(captured).collect::<Vec<_>>(),
        "safari":{"executable":executable(s.executable_bytes(),s.executable_sha256(),s.architectures()),"info":captured(s.info()),"resource_seal":captured(s.resource_seal()),"resources":SAFARI_RESOURCES.iter().zip(s.resources()).map(|(name,p)|json!({"name":name,"bytes":p.bytes(),"sha256":hex(p.sha256())})).collect::<Vec<_>>()},
        "provider":{"executable":executable(p.executable_bytes(),p.executable_sha256(),p.architectures()),"info":captured(p.info()),"pins":captured(p.pins()),"provisioning_profile":captured(p.provisioning_profile()),"resource_seal":captured(p.resource_seal()),"locales":p.locales().iter().map(captured).collect::<Vec<_>>()},
        "unsigned_capture":build.as_ref().map(|b|{let u=b.unsigned();let s=u.safari();let p=u.provider();json!({"executable":captured(u.executable()),"info":captured(u.info()),"provisioning_profile":captured(u.provisioning_profile()),"locales":u.locales().iter().map(captured).collect::<Vec<_>>(),"safari":{"executable":captured(s.executable()),"info":captured(s.info()),"resources":s.resources().iter().map(captured).collect::<Vec<_>>()},"provider":{"executable":captured(p.executable()),"info":captured(p.info()),"pins":captured(p.pins()),"provisioning_profile":captured(p.provisioning_profile()),"locales":p.locales().iter().map(captured).collect::<Vec<_>>()}})}),
        "root_agent_pins":hex(result.root_agent_pins().encoded()),"compiled_root_agent_pins_compared":true,
        "common_agent_pin_sets_compared":true,"agent_pins_authenticated":false,"profile_authorization_verified":false,"build_to_signed_byte_correspondence_verified":build.is_some(),
        "source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,"installable":false,"revocation_fresh":false,"notarization_verified":false,"native_runtime_qualified":false}))
}
fn execute(bytes:&[u8])->Result<serde_json::Value,Error>{
    if bytes.is_empty()||bytes.len()>16384{return Err(Error::Expected);}
    let probe:RoleProbe=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    if probe.role.as_deref()==Some("application-agent-pins"){return application_agent_cli::execute(bytes);}
    if probe.role.as_deref()==Some("runtime-signing-request"){return runtime_release_cli::execute(bytes);}
    if probe.role.as_deref()==Some("application-runtime-signing-request"){return runtime_release_cli::execute_application(bytes);}
    if probe.role.as_deref()==Some("review-bundle"){return execute_bundle(bytes);}
    if probe.role.as_deref()==Some("network-provider-bundle"){return execute_provider(bytes);}
    if probe.role.as_deref()==Some("safari-bundle"){return execute_safari(bytes);}
    if probe.role.as_deref()==Some("application-bundle"){return execute_application(bytes);}
    let value:Request=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    let edition=match value.edition.as_str(){"community"=>Edition::Community,"commercial"=>Edition::Commercial,_=>return Err(Error::Expected)};
    if value.schema!=1{return Err(Error::Expected);}
    let architectures=value.architectures.iter().map(|value|Architecture::parse(value)).collect::<Result<Vec<_>,_>>()?;
    if matches!(value.role,Some(Role::CodeVerifier)){return execute_verifier(value,&architectures);}
    let expected=ExpectedAgent::new(edition,&value.team_id,&value.release,&value.source_sha256,&value.binary,value.portable_proxy,&architectures,value.artifact_bytes,&value.artifact_sha256)?;
    let build=if let Some(input)=value.build_input.as_ref(){
        let unsigned=ExpectedUnsignedAgent::new(input.artifact_bytes,&input.artifact_sha256)?;
        Some(inspect_build(&expected,&unsigned,Path::new(&input.artifact),Path::new(&value.artifact))?)
    }else{None};
    let standalone=if build.is_none(){Some(inspect(&expected,Path::new(&value.artifact))?)}else{None};
    let result=build.as_ref().map(|item|item.signed()).or(standalone.as_ref()).ok_or(Error::Expected)?;
    if !result.matches(&expected){return Err(Error::Expected);}
    Ok(json!({"status":if build.is_some(){"observed_signed_agent_build_delta"}else{"observed_signed_agent"},"kind":"offline-signed-agent-observation","bytes":result.bytes(),"sha256":hex(result.sha256()),
        "edition":value.edition,"release":value.release,"team_id":value.team_id,"binary":value.binary,"declared_source_reference":value.source_sha256,
        "architectures":result.architectures().iter().map(|item|json!({"target":item.architecture().target(),"digest_algorithm":item.digest_algorithm(),"cdhash":hex(item.cdhash())})).collect::<Vec<_>>(),
        "unsigned_capture":build.as_ref().map(|item|json!({"bytes":item.unsigned().bytes(),"sha256":hex(item.unsigned().sha256())})),
        "build_to_signed_byte_correspondence_verified":build.is_some(),
        "source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,"installable":false,
        "revocation_fresh":false,"notarization_verified":false,"native_agent_runtime_qualified":false}))
}
fn execute_verifier(value:Request,architectures:&[Architecture])->Result<serde_json::Value,Error>{
    if value.binary!="milvago-code-verifier"||value.portable_proxy{return Err(Error::Expected);}
    let expected=ExpectedVerifier::new(edition(&value.edition)?,&value.team_id,&value.release,&value.source_sha256,architectures,value.artifact_bytes,&value.artifact_sha256)?;
    let build=if let Some(input)=value.build_input.as_ref(){
        let unsigned=ExpectedUnsignedVerifier::new(input.artifact_bytes,&input.artifact_sha256)?;
        Some(inspect_verifier_build(&expected,&unsigned,Path::new(&input.artifact),Path::new(&value.artifact))?)
    }else{None};
    let single=if build.is_none(){Some(inspect_verifier(&expected,Path::new(&value.artifact))?)}else{None};
    let (bytes,sha256,arches)=if let Some(result)=build.as_ref(){if !result.matches(&expected,result.unsigned()){return Err(Error::Expected);}(result.bytes(),result.sha256(),result.architectures())}
        else{let result=single.as_ref().ok_or(Error::Expected)?;if !result.matches(&expected){return Err(Error::Expected);}(result.bytes(),result.sha256(),result.architectures())};
    Ok(json!({"status":if build.is_some(){"observed_signed_verifier_build_delta"}else{"observed_signed_verifier"},"kind":"offline-signed-verifier-observation","role":"code-verifier","bytes":bytes,"sha256":hex(sha256),
        "edition":value.edition,"release":value.release,"team_id":value.team_id,"binary":value.binary,"declared_source_reference":value.source_sha256,
        "architectures":arches.iter().map(|item|json!({"target":item.architecture().target(),"digest_algorithm":item.digest_algorithm(),"cdhash":hex(item.cdhash())})).collect::<Vec<_>>(),
        "unsigned_capture":build.as_ref().map(|item|json!({"bytes":item.unsigned().bytes(),"sha256":hex(item.unsigned().sha256())})),"build_to_signed_byte_correspondence_verified":build.is_some(),
        "source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,"installable":false,"revocation_fresh":false,"notarization_verified":false,"native_runtime_qualified":false}))
}
fn edition(text:&str)->Result<Edition,Error>{match text{"community"=>Ok(Edition::Community),"commercial"=>Ok(Edition::Commercial),_=>Err(Error::Expected)}}
fn main(){
    let mut bytes=Vec::new();let result=if std::env::args_os().len()!=1{Err(Error::Expected)}else{io::stdin().take(16385).read_to_end(&mut bytes).map_err(|_|Error::Expected).and_then(|_|execute(&bytes))};
    match result{Ok(value)=>println!("{value}"),Err(error)=>{println!("{}",json!({"status":"needs_validation","reason":error.code(),"signing_authorized":false,"source_provenance_verified":false,"installable":false}));std::process::exit(2);}}
}

#[cfg(test)]
mod application_cli_tests{
    use super::*;
    fn request()->serde_json::Value{
        let part=|n:u8|json!({"bytes":100,"sha256":hex(&[n;32])});
        let pins=|provider:bool|if provider{json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent":{"cdhashes":["11".repeat(20)]}})}else{json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent_cdhashes":["11".repeat(20)]})};
        let raw=serde_json::to_string(&pins(true)).unwrap();
        json!({"schema":1,"role":"application-bundle","edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":"11".repeat(32),"architectures":["aarch64-apple-darwin"],"artifact":"/fixture/Milvago Community.app","root_agent_pins":hex(ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),Architecture::Arm64,[17;20]).unwrap().encoded()),
            "executable":part(1),"info":part(2),"provisioning_profile":part(3),"resource_seal":part(4),"locales":(0..8).map(|i|part(5+i)).collect::<Vec<_>>(),
            "safari":{"executable":part(13),"info":part(14),"resource_seal":part(15),"resources":(0..SAFARI_RESOURCE_COUNT as u8).map(|i|part(100+i)).collect::<Vec<_>>(),"agent_pins":serde_json::to_string(&pins(false)).unwrap()},
            "provider":{"executable":part(44),"info":part(45),"resource_seal":part(46),"pins":{"bytes":raw.len(),"sha256":"2f".repeat(32)},"agent_pins":raw,"provisioning_profile":part(48),"locales":(0..4).map(|i|part(49+i)).collect::<Vec<_>>()}})
    }
    #[test]fn application_cli_refuses_unknown_fields_and_arbitrary_child_paths(){for pointer in ["/artifact_extra","/build_input","/safari/artifact","/provider/artifact","/safari/edition","/provider/team_id"]{let mut v=request();let(parent,key)=pointer.rsplit_once('/').unwrap();v.pointer_mut(parent).unwrap()[key]=json!("application-private-marker");assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}}
    #[test]fn application_cli_refuses_null_wrong_scalars_and_incomplete_inventories(){for(pointer,value)in[("/safari",json!(null)),("/provider/agent_pins",json!({"image":"application-private-marker"})),("/locales",json!([])),("/safari/resources",json!([])),("/provider/locales",json!([])),("/info/bytes",json!(true)),("/provisioning_profile",json!({"image":"bad"}))]{let mut v=request();*v.pointer_mut(pointer).unwrap()=value;assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}}
    #[test]fn application_cli_refuses_duplicate_keys_at_root_and_each_child(){let raw=serde_json::to_string(&request()).unwrap();for(from,to)in[("{","{\"role\":\"application-bundle\","),("\"safari\":{","\"safari\":{\"info\":{},"),("\"provider\":{","\"provider\":{\"info\":{},")]{let v=raw.replacen(from,to,1);assert_eq!(execute(v.as_bytes()).err(),Some(Error::Expected));}}
    #[test]fn application_cli_refuses_foreign_edition_paths_and_pin_sets(){for(pointer,value)in[("/artifact",json!("/fixture/Milvago Enterprise.app")),("/edition",json!("commercial")),("/team_id",json!("BBBBBBBBBB")),("/release",json!("9.99.2")),("/provider/agent_pins",json!(serde_json::to_string(&json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent":{"cdhashes":["22".repeat(20)]}})).unwrap()))]{let mut v=request();*v.pointer_mut(pointer).unwrap()=value;if pointer=="/provider/agent_pins"{v["provider"]["pins"]["bytes"]=json!(v["provider"]["agent_pins"].as_str().unwrap().len());}assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}}
    #[test]fn application_cli_refuses_oversized_parts_and_unsupported_architectures(){for(pointer,value)in[("/executable/bytes",json!(67108865u64)),("/safari/executable/bytes",json!(67108865u64)),("/provider/executable/bytes",json!(67108865u64)),("/provisioning_profile/bytes",json!(1048577)),("/architectures",json!(["arm64e-apple-darwin"]))]{let mut v=request();*v.pointer_mut(pointer).unwrap()=value;assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}}
    #[cfg(not(target_os="macos"))]
    #[test]fn application_cli_valid_shape_still_requires_native_macos(){assert_eq!(execute(&serde_json::to_vec(&request()).unwrap()).err(),Some(Error::Unavailable));}
    #[test]fn application_cli_requires_canonical_independent_root_agent_frame(){
        let good=request();let expected:ApplicationRequest=serde_json::from_value(good.clone()).unwrap();prepare_application(&expected).unwrap();
        for value in [json!(null),json!(true),json!({"image":"application-private-marker"}),json!("00".repeat(128)),json!(good["root_agent_pins"].as_str().unwrap().to_ascii_uppercase()),json!("11".repeat(127))]{let mut v=good.clone();v["root_agent_pins"]=value;assert!(execute(&serde_json::to_vec(&v).unwrap()).is_err());}
        let mut v=good.clone();v.as_object_mut().unwrap().remove("root_agent_pins");assert!(execute(&serde_json::to_vec(&v).unwrap()).is_err());
        for which in 0..2{let mut v=good.clone();v["root_agent_pins"]=json!(hex(ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),if which==0{Architecture::Intel64}else{Architecture::Arm64},[if which==1{34}else{17};20]).unwrap().encoded()));assert!(execute(&serde_json::to_vec(&v).unwrap()).is_err());}
    }
    fn build_request()->serde_json::Value{
        let mut v=request();let executable=json!({"bytes":64,"sha256":"2a".repeat(32)});
        v["build_input"]=json!({"artifact":"/unsigned/Milvago Community.app","executable":executable,"info":v["info"].clone(),"provisioning_profile":v["provisioning_profile"].clone(),"locales":v["locales"].clone(),
            "safari":{"executable":executable,"info":v["safari"]["info"].clone(),"resources":v["safari"]["resources"].clone()},
            "provider":{"executable":executable,"info":v["provider"]["info"].clone(),"pins":v["provider"]["pins"].clone(),"provisioning_profile":v["provider"]["provisioning_profile"].clone(),"locales":v["provider"]["locales"].clone()}});v
    }
    #[test]fn application_build_cli_refuses_null_unknown_child_paths_and_duplicate_fields(){
        for(pointer,value)in[("/build_input",json!(null)),("/build_input/safari",json!({"image":"application-private-marker"})),("/build_input/provider/locales",json!([]))]{let mut v=build_request();*v.pointer_mut(pointer).unwrap()=value;assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
        for(parent,key)in[("/build_input","resource_seal"),("/build_input/safari","artifact"),("/build_input/provider","artifact")]{let mut v=build_request();v.pointer_mut(parent).unwrap()[key]=json!("application-private-marker");assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
        let raw=serde_json::to_string(&build_request()).unwrap().replacen("\"build_input\":{","\"build_input\":{\"artifact\":\"/unsigned/Milvago Community.app\",",1);assert_eq!(execute(raw.as_bytes()).err(),Some(Error::Expected));
    }
    #[test]fn application_build_cli_refuses_each_changed_resource_capture_without_fallback(){
        let mut pointers=vec!["/build_input/info/sha256".to_owned(),"/build_input/provisioning_profile/sha256".to_owned()];pointers.extend((0..8).map(|i|format!("/build_input/locales/{i}/sha256")));pointers.push("/build_input/safari/info/sha256".into());pointers.extend((0..SAFARI_RESOURCE_COUNT).map(|i|format!("/build_input/safari/resources/{i}/sha256")));pointers.extend(["/build_input/provider/info/sha256","/build_input/provider/pins/sha256","/build_input/provider/provisioning_profile/sha256"].iter().map(|p|p.to_string()));pointers.extend((0..4).map(|i|format!("/build_input/provider/locales/{i}/sha256")));assert_eq!(pointers.len(),18+SAFARI_RESOURCE_COUNT);
        for pointer in pointers{let mut v=build_request();*v.pointer_mut(&pointer).unwrap()=json!("ff".repeat(32));assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected),"{pointer}");}
    }
    #[test]fn application_build_cli_refuses_aliases_wrong_roles_and_relative_paths(){for path in ["/fixture/Milvago Community.app","/unsigned/Milvago Enterprise.app","/unsigned/Milvago Safari.appex","relative/Milvago Community.app"]{let mut v=build_request();v["build_input"]["artifact"]=json!(path);assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}}
    #[test]fn application_build_cli_requires_three_smaller_thin_executables(){for pointer in ["/build_input/executable/bytes","/build_input/safari/executable/bytes","/build_input/provider/executable/bytes"]{for size in [63,100,67108865]{let mut v=build_request();*v.pointer_mut(pointer).unwrap()=json!(size);assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}}let mut v=build_request();v["architectures"]=json!(["aarch64-apple-darwin","x86_64-apple-darwin"]);assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
    #[cfg(not(target_os="macos"))]
    #[test]fn application_build_cli_has_no_non_native_signed_only_fallback(){assert_eq!(execute(&serde_json::to_vec(&build_request()).unwrap()).err(),Some(Error::Unavailable));}
}

#[cfg(test)]
mod safari_cli_tests{
    use super::*;
    fn request()->serde_json::Value{
        let part=|n:u8|json!({"bytes":100,"sha256":hex(&[n;32])});
        json!({"schema":1,"role":"safari-bundle","edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":"11".repeat(32),
            "architectures":["aarch64-apple-darwin"],"artifact":"/fixture/Milvago Safari.appex","executable":part(1),"info":part(2),"resource_seal":part(3),
            "resources":(0..SAFARI_RESOURCE_COUNT as u8).map(|i|part(4+i)).collect::<Vec<_>>(),"agent_pins":serde_json::to_string(&json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent_cdhashes":["11".repeat(20)]})).unwrap()})
    }
    #[test]fn safari_cli_refuses_unknown_duplicate_null_and_wrong_scalar_fields(){
        for(key,value)in[("schema",json!(true)),("executable",json!({"image":"bad"})),("agent_pins",json!({"image":"bad"})),("resources",json!(null)),("build_input",json!({})),("provisioning_profile",json!({})),("resources",json!([]))]{let mut v=request();v[key]=value;assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
        let raw=serde_json::to_string(&request()).unwrap().replacen("{","{\"role\":\"safari-bundle\",",1);assert_eq!(execute(raw.as_bytes()).err(),Some(Error::Expected));
    }
    #[test]fn safari_cli_refuses_wrong_context_paths_and_unbounded_capture_parts(){
        for(key,value)in[("team_id",json!("BBBBBBBBBB")),("release",json!("9.99.2")),("edition",json!("commercial")),("artifact",json!("/fixture/Milvago Review.app")),("info",json!({"bytes":16385,"sha256":"11".repeat(32)})),("architectures",json!(["arm64e-apple-darwin"]))]{let mut v=request();v[key]=value;assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn safari_cli_cannot_mint_an_observation_on_another_platform(){assert_eq!(execute(&serde_json::to_vec(&request()).unwrap()).err(),Some(Error::Unavailable));}
    fn build_request()->serde_json::Value{
        let mut v=request();v["build_input"]=json!({"artifact":"/unsigned/Milvago Safari.appex","executable":{"bytes":64,"sha256":"2a".repeat(32)},"info":v["info"].clone(),"resources":v["resources"].clone()});v
    }
    #[test]fn safari_build_cli_refuses_present_null_duplicate_unknown_and_wrong_fields(){
        for value in [json!(null),json!({}),json!({"image":"fixture"})]{let mut v=build_request();v["build_input"]=value;assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
        for(key,value)in[("artifact",json!({"image":"fixture"})),("resources",json!([])),("info",json!({"bytes":true,"sha256":"11".repeat(32)})),("resource_seal",json!({"bytes":100,"sha256":"11".repeat(32)})),("agent",json!({}))]{let mut v=build_request();v["build_input"][key]=value;assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
        let raw=serde_json::to_string(&build_request()).unwrap().replacen("\"build_input\":{","\"build_input\":{\"artifact\":\"/unsigned/Milvago Safari.appex\",",1);assert_eq!(execute(raw.as_bytes()).err(),Some(Error::Expected));
    }
    #[test]fn safari_build_cli_requires_matching_resource_captures_thin_input_and_distinct_paths(){
        for i in 0..1+SAFARI_RESOURCE_COUNT{let mut v=build_request();if i==0{v["build_input"]["info"]["sha256"]=json!("ff".repeat(32));}else{v["build_input"]["resources"][i-1]["sha256"]=json!("ff".repeat(32));}assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));}
        let mut v=build_request();v["architectures"]=json!(["aarch64-apple-darwin","x86_64-apple-darwin"]);assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));
        let mut v=build_request();v["build_input"]["artifact"]=v["artifact"].clone();assert_eq!(execute(&serde_json::to_vec(&v).unwrap()).err(),Some(Error::Expected));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn safari_build_cli_never_mints_a_portable_signature_or_correspondence(){assert_eq!(execute(&serde_json::to_vec(&build_request()).unwrap()).err(),Some(Error::Unavailable));}
}

#[cfg(test)]
mod tests{
    use super::*;
    fn request()->serde_json::Value{json!({"schema":1,"edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":"11".repeat(32),"binary":"fixture-agent","portable_proxy":true,"architectures":["aarch64-apple-darwin"],"artifact":"/fixture/fixture-agent","artifact_bytes":4096,"artifact_sha256":"22".repeat(32)})}
    #[test]fn rejects_images_unknown_fields_duplicates_and_wrong_types(){
        for (key,value)in[("artifact",json!({"image":"bad"})),("schema",json!(true)),("portable_proxy",json!("yes")),("architectures",json!([0])),("extra",json!(true))]{let mut row=request();row[key]=value;assert_eq!(execute(&serde_json::to_vec(&row).unwrap()),Err(Error::Expected));}
        assert_eq!(execute(br#"{"schema":1,"schema":1}"#),Err(Error::Expected));assert_eq!(execute(&vec![b'x';16385]),Err(Error::Expected));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn non_macos_cannot_convert_a_request_into_signature_observation(){assert_eq!(execute(&serde_json::to_vec(&request()).unwrap()),Err(Error::Unavailable));}
    #[test]fn build_input_refuses_null_images_extra_fields_duplicates_and_invalid_captures(){
        for bad in [json!(null),json!({"image":"bad"}),json!({"artifact":"/a/fixture-agent","artifact_bytes":true,"artifact_sha256":"11".repeat(32)}),json!({"artifact":"/a/fixture-agent","artifact_bytes":128,"artifact_sha256":"00".repeat(32)}),json!({"artifact":"/a/fixture-agent","artifact_bytes":128,"artifact_sha256":"11".repeat(32),"extra":true})]{
            let mut value=request();value["build_input"]=bad;assert_eq!(execute(&serde_json::to_vec(&value).unwrap()),Err(Error::Expected));
        }
        let mut value=request();value["build_input"]=json!({"artifact":"/a/fixture-agent","artifact_bytes":128,"artifact_sha256":"11".repeat(32)});
        let text=serde_json::to_string(&value).unwrap().replace("\"artifact_bytes\":128","\"artifact_bytes\":128,\"artifact_bytes\":128");assert_eq!(execute(text.as_bytes()),Err(Error::Expected));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn build_input_never_manufactures_native_correspondence_on_linux(){let mut value=request();value["build_input"]=json!({"artifact":"/a/fixture-agent","artifact_bytes":128,"artifact_sha256":"11".repeat(32)});assert_eq!(execute(&serde_json::to_vec(&value).unwrap()),Err(Error::Unavailable));}
    #[test]fn verifier_cli_requires_its_exact_role_binary_and_sandbox_profile(){
        for (role,binary,proxy)in[(json!("image"),"milvago-code-verifier",false),(json!(null),"milvago-code-verifier",false),(json!({"image":"synthetic"}),"milvago-code-verifier",false),(json!("code-verifier"),"fixture-agent",false),(json!("code-verifier"),"milvago-code-verifier",true)]{
            let mut value=request();value["role"]=role;value["binary"]=json!(binary);value["portable_proxy"]=json!(proxy);assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));
        }
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn verifier_cli_never_converts_a_role_claim_into_native_facts(){
        let mut value=request();value["role"]=json!("code-verifier");value["binary"]=json!("milvago-code-verifier");value["portable_proxy"]=json!(false);
        assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Unavailable));
        value["build_input"]=json!({"artifact":"/before/milvago-code-verifier","artifact_bytes":2048,"artifact_sha256":"33".repeat(32)});
        assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Unavailable));
    }

    fn bundle_request()->serde_json::Value{json!({"schema":1,"role":"review-bundle","edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":"11".repeat(32),"architectures":["aarch64-apple-darwin"],"artifact":"/fixture/Milvago Review.app","review":{"bytes":4096,"sha256":"22".repeat(32)},"verifier":{"bytes":4096,"sha256":"33".repeat(32)},"info":{"bytes":2048,"sha256":"44".repeat(32)},"resource_seal":{"bytes":2048,"sha256":"55".repeat(32)}})}
    #[test]fn review_bundle_cli_rejects_other_roles_duplicate_fields_and_extra_paths(){
        for (key,value)in[("role",json!("agent")),("binary",json!("milvago-macos-review")),("portable_proxy",json!(false)),("extra",json!(true)),("artifact",json!({"image":"synthetic"})),("architectures",json!(["aarch64-apple-darwin","aarch64-apple-darwin"]))]{let mut row=bundle_request();row[key]=value;assert_eq!(execute(&serde_json::to_vec(&row).unwrap()).err(),Some(Error::Expected));}
        let text=serde_json::to_string(&bundle_request()).unwrap().replace("\"bytes\":2048","\"bytes\":2048,\"bytes\":2048");assert_eq!(execute(text.as_bytes()).err(),Some(Error::Expected));
    }
    #[test]fn review_bundle_cli_bounds_all_parts_and_rejects_non_scalar_captures(){
        for key in ["review","verifier","info","resource_seal"]{
            for bad in [json!(null),json!({"image":"synthetic"}),json!({"bytes":true,"sha256":"11".repeat(32)}),json!({"bytes":4096,"sha256":"00".repeat(32)}),json!({"bytes":4096,"sha256":"11".repeat(32),"extra":true})]{let mut row=bundle_request();row[key]=bad;assert_eq!(execute(&serde_json::to_vec(&row).unwrap()).err(),Some(Error::Expected));}
        }
        for key in ["info","resource_seal"]{let mut row=bundle_request();row[key]["bytes"]=json!(128*1024*1024);assert_eq!(execute(&serde_json::to_vec(&row).unwrap()).err(),Some(Error::Expected));}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn review_bundle_cli_never_creates_native_observations_on_linux(){assert_eq!(execute(&serde_json::to_vec(&bundle_request()).unwrap()).err(),Some(Error::Unavailable));}

    fn bundle_input()->serde_json::Value{json!({"artifact":"/before/Milvago Review.app","review":{"bytes":2048,"sha256":"66".repeat(32)},"verifier":{"bytes":2048,"sha256":"77".repeat(32)},"info":{"bytes":2048,"sha256":"44".repeat(32)}})}
    #[test]fn review_bundle_build_cli_rejects_null_extra_files_and_mismatched_info(){
        for bad in [json!(null),json!({"image":"bad"}),{let mut input=bundle_input();input["resource_seal"]=json!({"bytes":1,"sha256":"88".repeat(32)});input},{let mut input=bundle_input();input["info"]["sha256"]=json!("88".repeat(32));input},{let mut input=bundle_input();input["review"]["bytes"]=json!(true);input}]{
            let mut row=bundle_request();row["build_input"]=bad;assert_eq!(execute(&serde_json::to_vec(&row).unwrap()).err(),Some(Error::Expected));
        }
        let mut row=bundle_request();row["build_input"]=bundle_input();let text=serde_json::to_string(&row).unwrap().replace("\"bytes\":2048","\"bytes\":2048,\"bytes\":2048");assert_eq!(execute(text.as_bytes()).err(),Some(Error::Expected));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn review_bundle_build_cli_never_accepts_portable_signature_claims(){let mut row=bundle_request();row["build_input"]=bundle_input();assert_eq!(execute(&serde_json::to_vec(&row).unwrap()).err(),Some(Error::Unavailable));}


    fn provider_request()->serde_json::Value{
        let part=|n|json!({"bytes":128,"sha256":format!("{n:02x}").repeat(32)});
        let pins=serde_json::to_string(&json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent":{"cdhashes":["11".repeat(20)]}})).unwrap();
        json!({"schema":1,"role":"network-provider-bundle","edition":"community","team_id":"AAAAAAAAAA","release":"9.99.1","source_sha256":"11".repeat(32),"architectures":["aarch64-apple-darwin"],
            "artifact":"/fixture/ai.milvago.community.network-proxy.systemextension","executable":part(1),"info":part(2),"pins":{"bytes":pins.len(),"sha256":"03".repeat(32)},"agent_pins":pins,"provisioning_profile":part(4),"resource_seal":part(5),"locales":[part(6),part(7),part(8),part(9)]})
    }
    #[test]fn provider_cli_refuses_missing_roles_unknown_fields_and_malformed_captures(){
        for(key,bad)in[("role",json!(null)),("role",json!("provider")),("agent_pins",json!({"image":"fixture"})),("pins",json!(null)),("provisioning_profile",json!({"bytes":true,"sha256":"04".repeat(32)})),("locales",json!([])),("extra",json!(true))]{let mut value=provider_request();value[key]=bad;assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));}
        let mut value=provider_request();value.as_object_mut().unwrap().remove("role");assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));
        let raw=serde_json::to_string(&provider_request()).unwrap().replace("\"schema\":1","\"schema\":1,\"schema\":1");assert_eq!(execute(raw.as_bytes()).err(),Some(Error::Expected));
    }
    #[test]fn provider_cli_cannot_import_review_or_agent_authority_fields(){
        for(key,bad)in[("review",json!({})),("verifier",json!({})),("portable_proxy",json!(true)),("binary",json!("milvago-browser-agent")),("build_input",json!({})),("artifact",json!("/fixture/Milvago Review.app"))]{let mut value=provider_request();value[key]=bad;assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn provider_cli_on_linux_cannot_mint_a_native_observation(){assert_eq!(execute(&serde_json::to_vec(&provider_request()).unwrap()).err(),Some(Error::Unavailable));}
    fn provider_build_request()->serde_json::Value{
        let mut value=provider_request();let mut input=json!({"artifact":"/unsigned/ai.milvago.community.network-proxy.systemextension","executable":{"bytes":64,"sha256":"1f".repeat(32)}});
        for key in ["info","pins","provisioning_profile","locales"]{input[key]=value[key].clone();}value["build_input"]=input;value
    }
    #[test]fn provider_build_cli_refuses_null_duplicates_unknown_fields_and_wrong_types(){
        for bad in [json!(null),json!({}),json!({"image":"fixture"})]{let mut value=provider_build_request();value["build_input"]=bad;assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));}
        for(key,bad)in[("artifact",json!({"image":"fixture"})),("executable",json!({"bytes":true,"sha256":"1f".repeat(32)})),("resource_seal",json!({"bytes":128,"sha256":"05".repeat(32)})),("review",json!({})),("locales",json!([]))]{let mut value=provider_build_request();value["build_input"][key]=bad;assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));}
        let raw=serde_json::to_string(&provider_build_request()).unwrap().replace("\"build_input\":{","\"build_input\":{\"artifact\":\"/unsigned/ai.milvago.community.network-proxy.systemextension\",");assert_eq!(execute(raw.as_bytes()).err(),Some(Error::Expected));
    }
    #[test]fn provider_build_cli_refuses_changed_resources_fat_inputs_and_path_aliases(){
        for key in ["info","pins","provisioning_profile"]{let mut value=provider_build_request();value["build_input"][key]["sha256"]=json!("ff".repeat(32));assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));}
        let mut value=provider_build_request();value["build_input"]["locales"][3]["sha256"]=json!("ff".repeat(32));assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));
        let mut value=provider_build_request();value["architectures"]=json!(["aarch64-apple-darwin","x86_64-apple-darwin"]);assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));
        let mut value=provider_build_request();value["build_input"]["artifact"]=value["artifact"].clone();assert_eq!(execute(&serde_json::to_vec(&value).unwrap()).err(),Some(Error::Expected));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn provider_build_cli_never_mints_a_portable_signature_observation(){assert_eq!(execute(&serde_json::to_vec(&provider_build_request()).unwrap()).err(),Some(Error::Unavailable));}

}
