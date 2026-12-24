//! Closed capture inputs, then in-process native observations. JSON is never an
//! observation, and this command neither signs nor reserves a release.
use super::*;
use milvago_macos_artifact_identity::{RuntimeReleaseContext,prepare_runtime_release,prepare_application_runtime_release};
use milvago_macos_artifact_identity::{SignedAgentBuildObservation,SignedVerifierBuildObservation,SignedReviewBundleBuildObservation,SignedProviderBundleBuildObservation};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Unsigned{artifact:String,executable:BundlePart}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent{architecture:String,artifact:String,executable:BundlePart,build_input:Unsigned}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Verifier{artifact:String,executable:BundlePart,build_input:Unsigned}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Review{artifact:String,review:BundlePart,verifier:BundlePart,info:BundlePart,resource_seal:BundlePart,build_input:BundleBuildInput}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provider{artifact:String,executable:BundlePart,info:BundlePart,pins:BundlePart,agent_pins:String,provisioning_profile:BundlePart,resource_seal:BundlePart,locales:[BundlePart;4],build_input:ProviderBuildInput}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{schema:u32,role:String,edition:String,team_id:String,release:String,source_sha256:String,architecture:String,expires_at:String,agents:Vec<Agent>,verifier:Verifier,review:Review,provider:Provider}
struct Prepared{input:Request,context:RuntimeReleaseContext,agents:Vec<(ExpectedAgent,ExpectedUnsignedAgent)>,verifier:ExpectedVerifier,unsigned_verifier:ExpectedUnsignedVerifier,review:ExpectedReviewBundle,unsigned_review:ExpectedUnsignedReviewBundle,provider:ExpectedProviderBundle,unsigned_provider:ExpectedUnsignedProviderBundle}
fn paths(before:&str,after:&str,name:&str)->Result<(),Error>{
    if before==after{return Err(Error::Expected);}
    for text in [before,after]{
        let parts=text.split('/').skip(1).collect::<Vec<_>>();
        if !text.starts_with('/')||text.len()>1023||!text.bytes().all(|b|(32..=126).contains(&b))||parts.iter().any(|p|p.is_empty()||matches!(*p,"."|".."))
            ||Path::new(text).file_name()!=Some(std::ffi::OsStr::new(name))||parts[..parts.len().saturating_sub(1)].iter().any(|p|p.ends_with(".app")){return Err(Error::Expected);}
    }Ok(())
}
fn prepare(bytes:&[u8])->Result<Prepared,Error>{
    if bytes.is_empty()||bytes.len()>16384{return Err(Error::Expected);}
    let v:Request=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    prepare_request(v)
}
fn prepare_request(v:Request)->Result<Prepared,Error>{
    if v.schema!=1||v.role!="runtime-signing-request"||v.agents.len()!=2{return Err(Error::Expected);}
    let ed=edition(&v.edition)?;let architecture=Architecture::parse(&v.architecture)?;
    let context=RuntimeReleaseContext::new(ed,&v.team_id,&v.release,&v.source_sha256,architecture,&v.expires_at)?;
    let binary=if ed==Edition::Community{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    let mut agents=Vec::new();let mut arches=std::collections::BTreeSet::new();let mut locations=std::collections::BTreeSet::new();
    for a in &v.agents{
        let arch=Architecture::parse(&a.architecture)?;
        if !arches.insert(arch){return Err(Error::Expected);}
        paths(&a.build_input.artifact,&a.artifact,binary)?;
        for path in [&a.build_input.artifact,&a.artifact]{if !locations.insert(path.as_str()){return Err(Error::Expected);}}
        let expected=ExpectedAgent::new(ed,&v.team_id,&v.release,&v.source_sha256,binary,true,&[arch],a.executable.bytes,&a.executable.sha256)?;
        let unsigned=ExpectedUnsignedAgent::new(a.build_input.executable.bytes,&a.build_input.executable.sha256)?;
        if unsigned.bytes()>=a.executable.bytes{return Err(Error::Expected);}agents.push((expected,unsigned));
    }
    if arches!=std::collections::BTreeSet::from([Architecture::Arm64,Architecture::Intel64]){return Err(Error::Expected);}
    let p=&v.verifier;paths(&p.build_input.artifact,&p.artifact,"milvago-code-verifier")?;
    let verifier=ExpectedVerifier::new(ed,&v.team_id,&v.release,&v.source_sha256,&[architecture],p.executable.bytes,&p.executable.sha256)?;
    let unsigned_verifier=ExpectedUnsignedVerifier::new(p.build_input.executable.bytes,&p.build_input.executable.sha256)?;
    if unsigned_verifier.bytes()>=p.executable.bytes{return Err(Error::Expected);}
    let r=&v.review;let u=&r.build_input;paths(&u.artifact,&r.artifact,"Milvago Review.app")?;
    let review=ExpectedReviewBundle::new(ed,&v.team_id,&v.release,&v.source_sha256,&[architecture],bundle_part(&r.review)?,bundle_part(&r.verifier)?,bundle_part(&r.info)?,bundle_part(&r.resource_seal)?)?;
    let unsigned_review=ExpectedUnsignedReviewBundle::new(bundle_part(&u.review)?,bundle_part(&u.verifier)?,bundle_part(&u.info)?)?;
    if u.review.bytes>=r.review.bytes||u.verifier.bytes>=r.verifier.bytes||bundle_part(&u.info)?!=bundle_part(&r.info)?
        ||bundle_part(&r.verifier)?!=bundle_part(&p.executable)?||bundle_part(&u.verifier)?!=bundle_part(&p.build_input.executable)?{return Err(Error::Expected);}
    let f=&v.provider;let u=&f.build_input;
    let name=if ed==Edition::Community{"ai.milvago.community.network-proxy.systemextension"}else{"ai.milvago.commercial.network-proxy.systemextension"};paths(&u.artifact,&f.artifact,name)?;
    let locales=|parts:&[BundlePart;4]|parts.iter().map(bundle_part).collect::<Result<Vec<_>,_>>()?.try_into().map_err(|_|Error::Expected);
    let provider=ExpectedProviderBundle::new(ed,&v.team_id,&v.release,&v.source_sha256,&[architecture],bundle_part(&f.executable)?,bundle_part(&f.info)?,bundle_part(&f.pins)?,f.agent_pins.as_bytes(),bundle_part(&f.provisioning_profile)?,bundle_part(&f.resource_seal)?,locales(&f.locales)?)?;
    let unsigned_provider=ExpectedUnsignedProviderBundle::new(bundle_part(&u.executable)?,bundle_part(&u.info)?,bundle_part(&u.pins)?,bundle_part(&u.provisioning_profile)?,locales(&u.locales)?)?;
    if u.executable.bytes>=f.executable.bytes||bundle_part(&u.info)?!=bundle_part(&f.info)?||bundle_part(&u.pins)?!=bundle_part(&f.pins)?||bundle_part(&u.provisioning_profile)?!=bundle_part(&f.provisioning_profile)?||locales(&u.locales)?!=locales(&f.locales)?{return Err(Error::Expected);}
    for path in [&p.artifact,&p.build_input.artifact,&r.artifact,&r.build_input.artifact,&f.artifact,&f.build_input.artifact]{if !locations.insert(path.as_str()){return Err(Error::Expected);}}
    drop(locations);
    Ok(Prepared{input:v,context,agents,verifier,unsigned_verifier,review,unsigned_review,provider,unsigned_provider})
}
struct Observed{agents:Vec<SignedAgentBuildObservation>,verifier:SignedVerifierBuildObservation,review:SignedReviewBundleBuildObservation,flow:SignedProviderBundleBuildObservation}
fn observe(p:&Prepared)->Result<Observed,Error>{
    let v=&p.input;
    let mut agents=Vec::new();for(a,(expected,unsigned))in v.agents.iter().zip(&p.agents){agents.push(inspect_build(expected,unsigned,Path::new(&a.build_input.artifact),Path::new(&a.artifact))?);}
    let verifier=inspect_verifier_build(&p.verifier,&p.unsigned_verifier,Path::new(&v.verifier.build_input.artifact),Path::new(&v.verifier.artifact))?;
    let review=inspect_review_bundle_build(&p.review,&p.unsigned_review,Path::new(&v.review.build_input.artifact),Path::new(&v.review.artifact))?;
    let flow=inspect_provider_bundle_build(&p.provider,&p.unsigned_provider,Path::new(&v.provider.build_input.artifact),Path::new(&v.provider.artifact))?;
    Ok(Observed{agents,verifier,review,flow})
}
pub(super) fn execute(bytes:&[u8])->Result<serde_json::Value,Error>{
    let p=prepare(bytes)?;let o=observe(&p)?;
    let result=prepare_runtime_release(&p.context,&o.agents,&o.verifier,&o.review,&o.flow)?;
    let payload=std::str::from_utf8(result.canonical_payload()).map_err(|_|Error::Expected)?;
    Ok(json!({"status":"runtime_release_signing_request_prepared","kind":"offline-macos-runtime-release-signing-request","architecture":result.architecture().target(),"canonical_payload":payload,"signing_message_hex":hex(&result.signing_message()),
        "build_to_signed_byte_correspondence_verified":true,"source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,"release_reserved":false,"agent_pins_authenticated":false,"factory_custody_verified":false,"installable":false,"notarization_verified":false,"revocation_fresh":false,"native_runtime_qualified":false}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplicationRequestInput{schema:u32,role:String,runtime:Request,application:ApplicationRequest}
struct PreparedApplication{runtime:Prepared,application:ApplicationRequest,expected:ExpectedApplicationBundle,unsigned:ExpectedUnsignedApplicationBundle}
fn prepare_application_request(bytes:&[u8])->Result<PreparedApplication,Error>{
    if bytes.is_empty()||bytes.len()>16384{return Err(Error::Expected);}
    let v:ApplicationRequestInput=serde_json::from_slice(bytes).map_err(|_|Error::Expected)?;
    if v.schema!=2||v.role!="application-runtime-signing-request"{return Err(Error::Expected);}
    let runtime=prepare_request(v.runtime)?;let r=&runtime.input;let app=v.application;
    if app.edition!=r.edition||app.team_id!=r.team_id||app.release!=r.release||app.source_sha256!=r.source_sha256
        ||app.architectures!=[r.architecture.clone()]{return Err(Error::Metadata);}
    let(expected,unsigned)=super::prepare_application(&app)?;let unsigned=unsigned.ok_or(Error::Expected)?;
    let before=&app.build_input.as_ref().ok_or(Error::Expected)?.artifact;
    paths(before,&app.artifact,if app.edition=="community"{"Milvago Community.app"}else{"Milvago Enterprise.app"})?;
    let mut locations=std::collections::BTreeSet::new();
    for a in &r.agents{locations.insert(a.artifact.as_str());locations.insert(a.build_input.artifact.as_str());}
    for path in [&r.verifier.artifact,&r.verifier.build_input.artifact,&r.review.artifact,&r.review.build_input.artifact,&r.provider.artifact,&r.provider.build_input.artifact,before,&app.artifact]{
        if !locations.insert(path.as_str()){return Err(Error::Expected);}
    }
    drop(locations);
    Ok(PreparedApplication{runtime,application:app,expected,unsigned})
}
pub(super) fn execute_application(bytes:&[u8])->Result<serde_json::Value,Error>{
    let p=prepare_application_request(bytes)?;
    let input=p.application.build_input.as_ref().ok_or(Error::Expected)?;
    let app=inspect_application_bundle_build(&p.expected,&p.unsigned,Path::new(&input.artifact),Path::new(&p.application.artifact))?;
    let o=observe(&p.runtime)?;
    let result=prepare_application_runtime_release(&p.runtime.context,&o.agents,&o.verifier,&o.review,&o.flow,&app)?;
    let payload=std::str::from_utf8(result.canonical_payload()).map_err(|_|Error::Expected)?;
    Ok(json!({"status":"application_runtime_release_signing_request_prepared","kind":"offline-macos-application-runtime-release-signing-request","architecture":result.architecture().target(),"canonical_payload":payload,"signing_message_hex":hex(&result.signing_message()),
        "build_to_signed_byte_correspondence_verified":true,"source_provenance_verified":false,"signer_operation_observed":false,"signing_authorized":false,"release_reserved":false,"agent_pins_authenticated":false,"factory_custody_verified":false,"profile_authorization_verified":false,"installable":false,"notarization_verified":false,"revocation_fresh":false,"native_runtime_qualified":false}))
}

#[cfg(test)]
#[path="runtime_release_cli/tests.rs"]
mod tests;
