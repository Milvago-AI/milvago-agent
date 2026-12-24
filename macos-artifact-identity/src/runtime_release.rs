//! Measured signing request only: no signing key, release reservation or source
//! custody is established by this projection of opaque native observations.
use super::*;
use serde::{Serialize,Deserialize};
use std::collections::BTreeSet;

const DOMAIN:&[u8]=b"milvago.macos-runtime-release.v1\0";
#[derive(Debug,Clone)]
pub struct RuntimeReleaseContext{edition:Edition,team:String,release:String,source:String,architecture:Architecture,expires:String}
impl RuntimeReleaseContext{
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architecture:Architecture,expires:&str)->Result<Self,Error>{
        if team.len()!=10||!team.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())||!release_valid(release)||!expiry(expires){return Err(Error::Expected);}
        hex32(source)?;
        Ok(Self{edition,team:team.into(),release:release.into(),source:source.into(),architecture,expires:expires.into()})
    }
    pub fn architecture(&self)->Architecture{self.architecture}
    fn edition_name(&self)->&'static str{match self.edition{Edition::Community=>"community",Edition::Commercial=>"commercial"}}
    fn agent_binary(&self)->&'static str{match self.edition{Edition::Community=>"milvago-browser-agent",Edition::Commercial=>"milvago-commercial-bridge"}}
    fn matches(&self,native:&NativeExpected,architecture:Architecture,profile:u32,binary:&str)->Result<(),Error>{
        let mut team=[0;11];let mut release=[0;24];let mut source=[0;65];let mut name=[0;65];
        copy(&mut team,&self.team);copy(&mut release,&self.release);copy(&mut source,&self.source);copy(&mut name,binary);
        if native.edition!=match self.edition{Edition::Community=>0,Edition::Commercial=>1}||native.team!=team||native.release!=release||native.source!=source||native.binary!=name||native.profile!=profile{return Err(Error::Metadata);}
        if native.count!=1||native.cpus!=[architecture.cpu(),0]{return Err(Error::Architecture);}Ok(())
    }
}
// Same whole-second UTC subset as the Root consumer, including calendar checks.
// Expiry is a requested deadline; this function makes no current-time assertion.
fn expiry(value:&str)->bool{
    let b=value.as_bytes();if b.len()!=20||!b.iter().enumerate().all(|(i,c)|match i{4|7=>*c==b'-',10=>*c==b'T',13|16=>*c==b':',19=>*c==b'Z',_=>c.is_ascii_digit()}){return false;}
    let number=|a:usize,z:usize|b[a..z].iter().fold(0u32,|n,c|n*10+u32::from(c-b'0'));
    let year=number(0,4);let month=number(5,7);let day=number(8,10);
    let last=match month{1|3|5|7|8|10|12=>31,4|6|9|11=>30,2=>if year%4==0&&(year%100!=0||year%400==0){29}else{28},_=>return false};
    (1..=last).contains(&day)&&number(11,13)<24&&number(14,16)<60&&number(17,19)<60
}
#[derive(Debug,Serialize,Deserialize)]
struct Artifact{bytes:u64,cdhashes:Vec<String>,sha256:String}
#[derive(Debug,Serialize,Deserialize)]
struct Helpers{flow:Artifact,review:Artifact,verifier:Artifact}
// Field declaration order is the canonical wire order, also in the Root reader.
#[derive(Debug,Serialize)]
struct Manifest<'a>{agent:Artifact,architectures:[&'a str;1],edition:&'a str,expires_at:&'a str,helpers:Helpers,kind:&'static str,platform:&'static str,release:&'a str,schema:u32,source_sha256:&'a str,team_id:&'a str}

/// Exact domain-separated message, derived only from observations obtained in
/// this process. No JSON deserializer or public constructor accepts measurements.
/// A signer must separately establish custody, release reservation and authority.
#[derive(Debug)]
pub struct RuntimeReleaseSigningRequest{payload:Vec<u8>,architecture:Architecture}
impl RuntimeReleaseSigningRequest{
    pub fn canonical_payload(&self)->&[u8]{&self.payload}
    pub fn signing_message(&self)->Vec<u8>{let mut value=Vec::with_capacity(DOMAIN.len()+self.payload.len());value.extend_from_slice(DOMAIN);value.extend_from_slice(&self.payload);value}
    pub fn architecture(&self)->Architecture{self.architecture}
}
fn one(values:&[ArchitectureHash],architecture:Architecture)->Result<&ArchitectureHash,Error>{
    if values.len()!=1||values[0].architecture()!=architecture{return Err(Error::Architecture);}
    // The actual runtime peer/verifier contract requires both explicit flags.
    // Generic factory capture may observe Runtime-only code; it cannot project
    // a runtime signing request that the installed peers would later refuse.
    let value=&values[0];if !matches!(value.digest_algorithm(),2|4)||value.signing_flags()&0x12000!=0x12000||value.signing_flags()&2!=0||*value.cdhash()==[0;20]{return Err(Error::Signature);}Ok(value)
}
fn artifact(bytes:u64,sha:&[u8;32],values:&[ArchitectureHash],architecture:Architecture)->Result<Artifact,Error>{
    if !(33..=LIMIT).contains(&bytes)||*sha==[0;32]{return Err(Error::Snapshot);}
    let hash=one(values,architecture)?;Ok(Artifact{bytes,cdhashes:vec![hex(hash.cdhash())],sha256:hex(sha)})
}
/// The current global Provider pin input depends on both thin Agent builds.
/// Observe both, but select exactly one file's size/SHA/CDHash for this manifest.
/// Review's embedded Verifier must be the exact standalone signed/unsigned copy.
pub fn prepare_runtime_release(context:&RuntimeReleaseContext,agents:&[SignedAgentBuildObservation],verifier:&SignedVerifierBuildObservation,review:&SignedReviewBundleBuildObservation,flow:&SignedProviderBundleBuildObservation)->Result<RuntimeReleaseSigningRequest,Error>{
    if agents.len()!=2{return Err(Error::Expected);}
    let mut architectures=BTreeSet::new();let mut pins=BTreeSet::new();let mut selected=None;
    for agent in agents{
        let signed=agent.signed();if signed.architectures().len()!=1{return Err(Error::Architecture);}
        let architecture=signed.architectures()[0].architecture();context.matches(&signed.expected.native,architecture,1,context.agent_binary())?;
        if !architectures.insert(architecture){return Err(Error::Architecture);}
        if agent.unsigned().bytes()>=signed.bytes(){return Err(Error::Snapshot);}
        let measured=artifact(signed.bytes(),signed.sha256(),signed.architectures(),architecture)?;
        if !pins.insert(measured.cdhashes[0].clone()){return Err(Error::Signature);}
        if architecture==context.architecture{selected=Some(measured);}
    }
    if architectures!=BTreeSet::from([Architecture::Arm64,Architecture::Intel64]){return Err(Error::Architecture);}
    let agent=selected.ok_or(Error::Architecture)?;let architecture=context.architecture;
    context.matches(verifier.runtime_context(),architecture,2,"milvago-code-verifier")?;
    context.matches(review.runtime_context(),architecture,3,"milvago-macos-review")?;
    context.matches(review.verifier_context(),architecture,2,"milvago-code-verifier")?;
    context.matches(flow.runtime_context(),architecture,4,"milvago-network-proxy")?;
    let nested=review.signed();let outer=one(verifier.architectures(),architecture)?;let inner=one(nested.verifier_architectures(),architecture)?;
    if nested.verifier_bytes()!=verifier.bytes()||nested.verifier_sha256()!=verifier.sha256()||outer.digest_algorithm()!=inner.digest_algorithm()||outer.cdhash()!=inner.cdhash()
        ||review.unsigned().verifier().bytes()!=verifier.unsigned().bytes()||review.unsigned().verifier().sha256()!=verifier.unsigned().sha256(){return Err(Error::Snapshot);}
    let provider_pins=flow.runtime_agent_pins()?;
    if provider_pins.len()!=pins.len()||provider_pins.iter().collect::<BTreeSet<_>>()!=pins.iter().collect::<BTreeSet<_>>(){return Err(Error::Metadata);}
    let verifier=artifact(verifier.bytes(),verifier.sha256(),verifier.architectures(),architecture)?;
    let review=artifact(nested.review_bytes(),nested.review_sha256(),nested.review_architectures(),architecture)?;
    let flow=artifact(flow.signed().executable_bytes(),flow.signed().executable_sha256(),flow.signed().architectures(),architecture)?;
    // Different roles must not be silently represented by one CodeDirectory.
    let mut roles=pins;for role in [&verifier,&review,&flow]{if !roles.insert(role.cdhashes[0].clone()){return Err(Error::Signature);}}
    let manifest=Manifest{agent,architectures:[architecture.target()],edition:context.edition_name(),expires_at:&context.expires,helpers:Helpers{flow,review,verifier},kind:"macos-runtime-release",platform:"macos",release:&context.release,schema:1,source_sha256:&context.source,team_id:&context.team};
    let payload=serde_json::to_vec(&manifest).map_err(|_|Error::Expected)?;
    if payload.is_empty()||payload.len()>8192{return Err(Error::Expected);}
    Ok(RuntimeReleaseSigningRequest{payload,architecture})
}

const APPLICATION_DOMAIN:&[u8]=b"milvago.macos-runtime-release.v2\0";
// This private decoder reads only the opaque request produced immediately above,
// preserving the historical v1 projection and its canonical field order intact.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ProjectedRuntime{agent:Artifact,architectures:Vec<String>,edition:String,expires_at:String,helpers:Helpers,kind:String,platform:String,release:String,schema:u32,source_sha256:String,team_id:String}
#[derive(Serialize)]
struct ApplicationArtifacts{app:Artifact,safari:Artifact}
#[derive(Serialize)]
struct ApplicationManifest{agent:Artifact,agent_cdhashes:Vec<String>,application:ApplicationArtifacts,architectures:Vec<String>,edition:String,expires_at:String,helpers:Helpers,kind:String,platform:String,release:String,schema:u32,source_sha256:String,team_id:String}

/// Complete versioned signing request from in-process native build observations.
/// It grants no signer, profile, release, installed-code or execution authority.
#[derive(Debug)]
pub struct ApplicationRuntimeReleaseSigningRequest{payload:Vec<u8>,architecture:Architecture}
impl ApplicationRuntimeReleaseSigningRequest{
    pub fn canonical_payload(&self)->&[u8]{&self.payload}
    pub fn signing_message(&self)->Vec<u8>{let mut value=APPLICATION_DOMAIN.to_vec();value.extend_from_slice(&self.payload);value}
    pub fn architecture(&self)->Architecture{self.architecture}
}

/// Keep the separately observed Provider identical to the signed AND unsigned
/// nested captures, including all resources and native signing facts. The two
/// real Agents remain distinct; only their exact pin union is shared by children.
pub fn prepare_application_runtime_release(context:&RuntimeReleaseContext,agents:&[SignedAgentBuildObservation],verifier:&SignedVerifierBuildObservation,review:&SignedReviewBundleBuildObservation,flow:&SignedProviderBundleBuildObservation,application:&SignedApplicationBundleBuildObservation)->Result<ApplicationRuntimeReleaseSigningRequest,Error>{
    let legacy=prepare_runtime_release(context,agents,verifier,review,flow)?;
    let projected:ProjectedRuntime=serde_json::from_slice(legacy.canonical_payload()).map_err(|_|Error::Expected)?;
    if projected.schema!=1{return Err(Error::Expected);}
    let architecture=context.architecture;
    context.matches(application.runtime_context(),architecture,6,"milvago-safari-app")?;
    context.matches(application.runtime_safari_context(),architecture,5,"milvago-safari-extension")?;
    if !application.runtime_provider_matches(flow){return Err(Error::Snapshot);}
    let signed=application.signed();
    if signed.root_agent_pins().architecture()!=architecture||projected.agent.cdhashes!=[hex(signed.root_agent_pins().agent_cdhash())]{return Err(Error::Metadata);}
    let app=artifact(signed.executable_bytes(),signed.executable_sha256(),signed.architectures(),architecture)?;
    let safari=artifact(signed.safari().executable_bytes(),signed.safari().executable_sha256(),signed.safari().architectures(),architecture)?;
    let mut pins=BTreeSet::new();
    for agent in agents{let a=agent.signed();pins.insert(hex(one(a.architectures(),a.architectures()[0].architecture())?.cdhash()));}
    for actual in [signed.safari().runtime_agent_pins()?,flow.runtime_agent_pins()?]{
        if actual.len()!=pins.len()||actual.into_iter().collect::<BTreeSet<_>>()!=pins{return Err(Error::Metadata);}
    }
    let mut roles=pins.clone();
    for value in [&projected.helpers.verifier,&projected.helpers.review,&projected.helpers.flow,&app,&safari]{
        if value.cdhashes.len()!=1||!roles.insert(value.cdhashes[0].clone()){return Err(Error::Signature);}
    }
    let manifest=ApplicationManifest{agent:projected.agent,agent_cdhashes:pins.into_iter().collect(),application:ApplicationArtifacts{app,safari},architectures:projected.architectures,
        edition:projected.edition,expires_at:projected.expires_at,helpers:projected.helpers,kind:projected.kind,platform:projected.platform,release:projected.release,schema:2,source_sha256:projected.source_sha256,team_id:projected.team_id};
    let payload=serde_json::to_vec(&manifest).map_err(|_|Error::Expected)?;
    if payload.is_empty()||payload.len()>8192{return Err(Error::Expected);}
    Ok(ApplicationRuntimeReleaseSigningRequest{payload,architecture})
}

#[cfg(test)]
#[path="runtime_release/tests.rs"]
mod tests;
