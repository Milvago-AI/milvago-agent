//! Root-selected release trust authorizes requirements, never a live peer.
use crate::Result;
use base64::{Engine as _,engine::general_purpose::STANDARD};
use milvago_browser_agent::Timestamp;
use ed25519_dalek::{Signature,VerifyingKey};
use serde::{Deserialize,Serialize};
#[cfg_attr(target_os = "macos", allow(unused_imports))]
use std::time::{Duration,Instant};

const DOMAIN:&[u8]=b"milvago.macos-runtime-release.v1\0";
const APPLICATION_DOMAIN:&[u8]=b"milvago.macos-runtime-release.v2\0";
const INPUT_LIMIT:usize=16384;
const PAYLOAD_LIMIT:usize=8192;
fn refused()->Box<dyn std::error::Error+Send+Sync>{"macOS runtime release requires reconciliation".into()}

#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Envelope{payload:String,signature:String}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Input{release_manifest:Envelope,release_public_key:String,schema:u32}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Artifact{bytes:u64,cdhashes:Vec<String>,sha256:String}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct CollectorDelivery {
    bundle_sha256: String,
    package_sha256: String,
}

#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Helpers {
    // Omit this member entirely for the historical canonical encodings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    collector: Option<CollectorDelivery>,
    flow: Artifact,
    review: Artifact,
    verifier: Artifact,
}
// Declaration order is the canonical wire order, independent of map features.
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Manifest{agent:Artifact,architectures:Vec<String>,edition:String,expires_at:String,helpers:Helpers,kind:String,platform:String,release:String,schema:u32,source_sha256:String,team_id:String}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct ApplicationArtifacts{app:Artifact,safari:Artifact}
#[derive(Clone,Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct ApplicationManifest{agent:Artifact,agent_cdhashes:Vec<String>,application:ApplicationArtifacts,architectures:Vec<String>,edition:String,expires_at:String,helpers:Helpers,kind:String,platform:String,release:String,schema:u32,source_sha256:String,team_id:String}
#[derive(Deserialize)]
struct Version{schema:u32}
struct ApplicationRequirements{artifacts:ApplicationArtifacts,agent_cdhashes:Vec<String>}

fn lower_hash(value:&str,bytes:usize)->bool{value.len()==bytes*2&&value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))&&value.bytes().any(|b|b!=b'0')}
fn decode(value:&str,limit:usize)->Result<Vec<u8>>{
    if value.is_empty()||value.len()>limit.div_ceil(3)*4{return Err(refused());}
    let raw=STANDARD.decode(value).map_err(|_|refused())?;
    if raw.len()>limit||STANDARD.encode(&raw)!=value{return Err(refused());}Ok(raw)
}
fn version(value:&str)->bool{
    let parts=value.split('.').collect::<Vec<_>>();parts.len()==3&&parts.iter().all(|p|!p.is_empty()&&p.len()<=5&&(p.len()==1||!p.starts_with('0'))&&p.bytes().all(|b|b.is_ascii_digit())&&p.parse::<u16>().is_ok())
}
fn artifact(value:&Artifact)->bool{
    (33..=134217728).contains(&value.bytes)&&lower_hash(&value.sha256,32)&&(1..=4).contains(&value.cdhashes.len())
        &&value.cdhashes.iter().all(|h|lower_hash(h,20))&&value.cdhashes.windows(2).all(|p|p[0]<p[1])
}
fn expiry_shape(value:&str)->bool{
    let bytes=value.as_bytes();if bytes.len()!=20{return false;}
    bytes.iter().enumerate().all(|(i,b)|match i{4|7=>*b==b'-',10=>*b==b'T',13|16=>*b==b':',19=>*b==b'Z',_=>b.is_ascii_digit()})&&bytes[17]<=b'5'
}

/// Construction requires a strict signature under the explicit Root bootstrap
/// key. That initial key choice does not authenticate Milvago independently.
pub(super) struct VerifiedRuntimeRelease{input:Input,manifest:Manifest,application:Option<ApplicationRequirements>,key:[u8;32],expires:Timestamp,commitment:[u8;32]}
enum Purpose<'a>{Current,Successor(&'a VerifiedRuntimeRelease),Predecessor}
/// An older requirement set exists only together with its authenticated,
/// newer, exactly compiled successor. It grants no activation authority.
pub(super) struct VerifiedPredecessor{previous:VerifiedRuntimeRelease,current:VerifiedRuntimeRelease}
/// Historical installation data only; no artifact or process authority.
pub(in crate::proxy::policy::installation) struct VerifiedOriginRelease(VerifiedRuntimeRelease);
impl VerifiedOriginRelease{
    pub(in crate::proxy::policy::installation) fn runtime(&self,uid:u32)->Result<Vec<u8>>{self.0.runtime(uid)}
    pub(in crate::proxy::policy::installation) fn version(&self)->&str{self.0.version()}
    pub(in crate::proxy::policy::installation) fn commitment(&self)->[u8;32]{self.0.commitment()}
}
impl VerifiedPredecessor{
    pub(super) fn parts(self)->(VerifiedRuntimeRelease,VerifiedRuntimeRelease){(self.previous,self.current)}
}
/// A prospective signed release, not authority to replace or execute code.
/// Only the currently installed release may choose its verification key.
pub(in crate::proxy::policy::installation) struct VerifiedSuccessor{previous:[u8;32],release:VerifiedRuntimeRelease}
impl VerifiedSuccessor{
    pub(in crate::proxy::policy::installation) fn check_package(&self, combined: bool, digest: &str) -> Result<()> {
        self.fresh()?;
        match (&self.release.manifest.helpers.collector, combined) {
            (Some(pair), true) if pair.package_sha256 == digest => Ok(()),
            (None, false) => Ok(()),
            _ => Err(refused()),
        }
    }

    pub(in crate::proxy::policy::installation) fn require_standalone(&self) -> Result<()> {
        if self.release.manifest.helpers.collector.is_some() { return Err(refused()); }
        Ok(())
    }

    pub(in crate::proxy::policy::installation) fn version(&self)->Result<&str>{self.fresh()?;Ok(self.release.version())}
    pub(in crate::proxy::policy::installation) fn runtime_intent(&self,account:super::Account,machine:&str,witnesses:Option<[[u8;32];2]>)->Result<(Vec<u8>,Vec<u8>)>{
        self.fresh()?;
        let value=(self.release.runtime(account.uid)?,super::bound_intent(&self.release,account,machine,witnesses)?);
        self.fresh()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn peers(&self)->Result<LifecyclePeers>{self.release.lifecycle_peers()}
    pub(in crate::proxy::policy::installation) fn binary_artifacts(&self)->Result<[milvago_macos_artifact_identity::ExpectedInstalledBinary;2]>{self.release.installed_binaries()}
    pub(in crate::proxy::policy::installation) fn review_artifact(&self)->Result<milvago_macos_artifact_identity::ExpectedInstalledReview>{self.release.installed_review()}
    pub(in crate::proxy::policy::installation) fn application_artifact(&self)->Result<milvago_macos_artifact_identity::ExpectedInstalledApplication>{self.release.installed_application()}
    pub(in crate::proxy::policy::installation) fn previous(&self)->[u8;32]{self.previous}
    pub(in crate::proxy::policy::installation) fn commitment(&self)->[u8;32]{self.release.commitment()}
    pub(in crate::proxy::policy::installation) fn encoded(&self)->Result<Vec<u8>>{self.release.encoded()}
    pub(in crate::proxy::policy::installation) fn fresh(&self)->Result<()>{self.release.fresh()}
    pub(in crate::proxy::policy::installation) fn publication_budget_at(
        &self, utc: Timestamp, monotonic: Instant, operation: super::super::BootstrapBudget,
    ) -> Result<PublicationBudget> {
        self.release.publication_budget_at(utc, monotonic, operation)
    }
}
pub(in crate::proxy::policy::installation) struct LifecyclePeers {
    agent: crate::proxy::peer::MacPeerPolicy,
    app: crate::proxy::peer::MacPeerPolicy,
}
impl LifecyclePeers {
    pub(in crate::proxy::policy::installation) fn agent(&self)->&crate::proxy::peer::MacPeerPolicy{&self.agent}
    pub(in crate::proxy::policy::installation) fn app(&self)->&crate::proxy::peer::MacPeerPolicy{&self.app}
}
#[derive(Clone,Copy)]
pub(in crate::proxy::policy::installation) struct PublicationBudget{expires:Timestamp,deadline:Instant}
impl PublicationBudget{
    #[cfg(test)]pub(in crate::proxy::policy::installation) fn elapsed_for_test(self)->Self{Self{deadline:Instant::now()-Duration::from_millis(1),..self}}
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{if Instant::now()>=self.deadline||Timestamp::now()>=self.expires{Err(refused())}else{Ok(())}}
}
// Service-side staging check. The privileged admission later verifies the same
// signed input against its own protected predecessor and installation records.
#[cfg(target_os="macos")]
pub(crate) fn check_staged_runtime(input:&[u8], version:&str, target:&str, team:&str)->Result<()> {
    let release = VerifiedRuntimeRelease::decode_for(input, Purpose::Predecessor)?;
    if release.application.is_none() || release.version()!=version || release.signing_team()!=team
        || release.manifest.architectures!=[target] {return Err(refused());}
    release.fresh()
}

impl VerifiedRuntimeRelease{
    pub(super) fn origin(&self,bytes:&[u8])->Result<VerifiedOriginRelease>{
        let value=VerifiedOriginRelease(Self::decode_for(bytes,Purpose::Predecessor)?);self.check_origin(&value)?;Ok(value)
    }
    pub(super) fn check_origin(&self,value:&VerifiedOriginRelease)->Result<()>{
        let old=&value.0;
        let parts=|v:&str|v.split('.').map(str::parse::<u16>).collect::<std::result::Result<Vec<_>,_>>();
        if old.key!=self.key||old.manifest.team_id!=self.manifest.team_id||old.manifest.architectures!=self.manifest.architectures
            ||old.application.is_none()||self.application.is_none()||parts(old.version())?>parts(self.version())?
            ||old.version()==self.version()&&old.commitment()!=self.commitment(){return Err(refused());}Ok(())
    }
    pub(super) fn verify(bytes:&[u8])->Result<Self>{
        Self::decode_for(bytes,Purpose::Current)
    }
    pub(super) fn successor(&self,bytes:&[u8])->Result<VerifiedSuccessor>{
        let release=Self::decode_for(bytes,Purpose::Successor(self))?;release.fresh()?;
        Ok(VerifiedSuccessor{previous:self.commitment(),release})
    }
    pub(super) fn predecessor(previous:&[u8],current:&[u8])->Result<VerifiedPredecessor>{
        Self::predecessor_for(previous,current,env!("CARGO_PKG_VERSION"))
    }
    fn predecessor_for(previous:&[u8],current:&[u8],compiled:&str)->Result<VerifiedPredecessor>{
        let previous=Self::decode_for(previous,Purpose::Predecessor)?;
        let current=Self::decode_for(current,Purpose::Successor(&previous))?;
        if current.manifest.release!=compiled{return Err(refused());}current.fresh()?;
        Ok(VerifiedPredecessor{previous,current})
    }
    pub(super) fn version(&self)->&str{&self.manifest.release}
    fn decode_for(bytes:&[u8],purpose:Purpose<'_>)->Result<Self>{
        let result=(||->Result<Self>{
            if bytes.is_empty()||bytes.len()>INPUT_LIMIT{return Err(refused());}
            let input:Input=serde_json::from_slice(bytes)?;if input.schema!=1{return Err(refused());}
            let key:[u8;32]=decode(&input.release_public_key,32)?.try_into().map_err(|_|refused())?;
            if matches!(&purpose,Purpose::Successor(old)if old.key!=key){return Err(refused());}
            let key_type=VerifyingKey::from_bytes(&key).map_err(|_|refused())?;
            let payload=decode(&input.release_manifest.payload,PAYLOAD_LIMIT)?;
            let signature=Signature::from_slice(&decode(&input.release_manifest.signature,64)?).map_err(|_|refused())?;
            // The bounded probe selects only a fixed domain. Full versioned
            // canonical decoding still follows signature verification.
            let wire_version:Version=serde_json::from_slice(&payload)?;
            let domain=match wire_version.schema{1=>DOMAIN,2=>APPLICATION_DOMAIN,_=>return Err(refused())};
            let mut message=Vec::with_capacity(domain.len()+payload.len());message.extend_from_slice(domain);message.extend_from_slice(&payload);
            key_type.verify_strict(&message,&signature).map_err(|_|refused())?;
            let(manifest,application,canonical)=if wire_version.schema==1{
                let manifest:Manifest=serde_json::from_slice(&payload)?;let canonical=serde_json::to_vec(&manifest)?==payload;(manifest,None,canonical)
            }else{
                let full:ApplicationManifest=serde_json::from_slice(&payload)?;let canonical=serde_json::to_vec(&full)?==payload;
                if full.schema!=2||full.architectures.len()!=1||full.agent_cdhashes.len()!=2||full.agent_cdhashes.iter().any(|p|!lower_hash(p,20))
                    ||full.agent_cdhashes.windows(2).any(|p|p[0]>=p[1])||full.agent.cdhashes.len()!=1||!full.agent_cdhashes.contains(&full.agent.cdhashes[0]){return Err(refused());}
                let roles=[&full.helpers.verifier,&full.helpers.review,&full.helpers.flow,&full.application.app,&full.application.safari];
                let mut pins=full.agent_cdhashes.iter().collect::<std::collections::BTreeSet<_>>();
                for a in roles{if !artifact(a)||a.cdhashes.len()!=1||!pins.insert(&a.cdhashes[0]){return Err(refused());}}
                drop(pins);
                let executables=[&full.application.app,&full.application.safari,&full.helpers.flow];
                if executables.iter().any(|a|a.bytes>64*1024*1024)||executables.iter().map(|a|a.bytes).sum::<u64>()>128*1024*1024{return Err(refused());}
                let application=ApplicationRequirements{artifacts:full.application,agent_cdhashes:full.agent_cdhashes};
                let manifest=Manifest{agent:full.agent,architectures:full.architectures,edition:full.edition,expires_at:full.expires_at,helpers:full.helpers,kind:full.kind,platform:full.platform,release:full.release,schema:1,source_sha256:full.source_sha256,team_id:full.team_id};
                (manifest,Some(application),canonical)
            };
            if let Some(pair) = &manifest.helpers.collector {
                if application.is_none() || manifest.edition != "commercial"
                    || !lower_hash(&pair.bundle_sha256, 32) || !lower_hash(&pair.package_sha256, 32)
                    || pair.bundle_sha256 == pair.package_sha256
                {
                    return Err(refused());
                }
            }
            if !canonical||manifest.schema!=1||manifest.kind!="macos-runtime-release"||manifest.platform!="macos"
                ||manifest.edition!=crate::extension_update::EDITION||!version(&manifest.release)
                ||manifest.team_id.len()!=10||!manifest.team_id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())||!lower_hash(&manifest.source_sha256,32)
                ||!matches!(manifest.architectures.iter().map(String::as_str).collect::<Vec<_>>().as_slice(),["aarch64-apple-darwin"]|["x86_64-apple-darwin"]|["aarch64-apple-darwin","x86_64-apple-darwin"])
                ||!expiry_shape(&manifest.expires_at)||![&manifest.agent,&manifest.helpers.flow,&manifest.helpers.review,&manifest.helpers.verifier].iter().all(|a|artifact(a)){return Err(refused());}
            match purpose{
                Purpose::Current=>if manifest.release!=env!("CARGO_PKG_VERSION"){return Err(refused());},
                Purpose::Predecessor=>{},
                Purpose::Successor(old)=>{
                    let parts=|value:&str|value.split('.').map(str::parse::<u16>).collect::<std::result::Result<Vec<_>,_>>();
                    if old.manifest.helpers.collector.is_some() && manifest.helpers.collector.is_none() {
                        return Err(refused());
                    }
                    if old.application.is_none()||application.is_none()||old.manifest.team_id!=manifest.team_id
                        ||old.manifest.architectures!=manifest.architectures||parts(&manifest.release)?<=parts(&old.manifest.release)?{
                        return Err(refused());
                    }
                },
            }
            let expires=Timestamp::parse_rfc3339(&manifest.expires_at)?;
            if expires.rfc3339_seconds()!=manifest.expires_at{return Err(refused());}
            let encoded=serde_json::to_vec(&input)?;
            let commitment=crate::proxy::policy::digest(b"milvago.macos.runtime-release-request.v1",&[&encoded]);
            Ok(Self{input,manifest,application,key,expires,commitment})
        })();result.map_err(|_|refused())
    }
    pub(super) fn fresh(&self)->Result<()>{if self.expires<=Timestamp::now(){Err(refused())}else{Ok(())}}
    #[cfg(test)]
    pub(super) fn publication_budget(&self,utc:Timestamp,monotonic:Instant)->Result<PublicationBudget>{
        let remaining=std::time::Duration::try_from(self.expires - utc).map_err(|_|refused())?;
        if remaining.is_zero(){return Err(refused());}
        let deadline=monotonic.checked_add(remaining.min(Duration::from_secs(30))).ok_or_else(refused)?;
        Ok(PublicationBudget{expires:self.expires,deadline})
    }
    pub(super) fn publication_budget_at(&self,utc:Timestamp,monotonic:Instant,operation:super::super::BootstrapBudget)->Result<PublicationBudget>{
        operation.check()?;
        let remaining=std::time::Duration::try_from(self.expires - utc).map_err(|_|refused())?;
        if remaining.is_zero(){return Err(refused());}
        let deadline=operation.deadline.min(monotonic.checked_add(remaining).ok_or_else(refused)?);
        let value=PublicationBudget{expires:self.expires,deadline};value.check()?;Ok(value)
    }
    pub(super) fn encoded(&self)->Result<Vec<u8>>{serde_json::to_vec(&self.input).map_err(|_|refused())}
    pub(super) fn key(&self)->[u8;32]{self.key}
    pub(super) fn commitment(&self)->[u8;32]{self.commitment}
    // Historical verification is intentional: installed peers remain pinned
    // after manufacture expiry and retirement. This does not authorize Active.
    pub(super) fn lifecycle_peers(&self)->Result<LifecyclePeers>{
        let app=self.application.as_ref().ok_or_else(refused)?;
        let m=&self.manifest;
        if m.architectures.len()!=1||m.agent.cdhashes.len()!=1||app.artifacts.app.cdhashes.len()!=1{return Err(refused());}
        let policy=|role:&str,value:&Artifact|->Result<crate::proxy::peer::MacPeerPolicy>{
            let hashes=value.cdhashes.iter().map(|text|{
                if !lower_hash(text,20){return Err(refused());}let mut hash=[0;20];
                for(index,byte)in hash.iter_mut().enumerate(){*byte=u8::from_str_radix(&text[index*2..index*2+2],16).map_err(|_|refused())?;}
                Ok(hash)
            }).collect::<Result<Vec<_>>>()?;
            crate::proxy::peer::MacPeerPolicy::new(&m.team_id,&format!("ai.milvago.{}{role}",m.edition),hashes).map_err(|_|refused())
        };
        Ok(LifecyclePeers{agent:policy(".agent",&m.agent)?,app:policy("",&app.artifacts.app)?})
    }
    #[cfg(test)]pub(super) fn expiry_for_test(&self)->Timestamp{self.expires}
    // A standalone installation can predate collector measurements.
    // Its source declaration must still agree with the installed bridge.
    pub(super) fn check_collector(&self, source: &str, digest: &str) -> Result<()> {
        let m = &self.manifest;
        if m.edition != "commercial" || self.application.is_none() || m.source_sha256 != source
            || !lower_hash(digest, 32)
            || m.helpers.collector.as_ref().is_some_and(|pin| pin.bundle_sha256 != digest)
        {
            return Err(refused());
        }
        Ok(())
    }
    pub(super) fn signing_team(&self)->&str{&self.manifest.team_id}
    pub(super) fn installed_binaries(&self)->Result<[milvago_macos_artifact_identity::ExpectedInstalledBinary;2]>{
        use milvago_macos_artifact_identity::{Architecture,Edition,ExpectedInstalledBinary,InstalledBinaryRole};
        let m=&self.manifest;let edition=match m.edition.as_str(){"community"=>Edition::Community,"commercial"=>Edition::Commercial,_=>return Err(refused())};
        let architectures=m.architectures.iter().map(|v|Architecture::parse(v).map_err(|_|refused())).collect::<Result<Vec<_>>>()?;
        let expected=|role,artifact:&Artifact|->Result<ExpectedInstalledBinary>{
            let hashes=artifact.cdhashes.iter().map(|text|{let mut out=[0;20];for(index,byte)in out.iter_mut().enumerate(){*byte=u8::from_str_radix(&text[index*2..index*2+2],16).map_err(|_|refused())?;}Ok(out)}).collect::<Result<Vec<_>>>()?;
            ExpectedInstalledBinary::new(edition,role,&m.team_id,&m.release,&m.source_sha256,&architectures,artifact.bytes,&artifact.sha256,&hashes).map_err(|_|refused())
        };
        Ok([expected(InstalledBinaryRole::Agent,&m.agent)?,expected(InstalledBinaryRole::Verifier,&m.helpers.verifier)?])
    }
    pub(super) fn installed_review(&self)->Result<milvago_macos_artifact_identity::ExpectedInstalledReview>{
        use milvago_macos_artifact_identity::{Architecture,Edition,CapturedReviewPart,ExpectedInstalledReview};
        let m=&self.manifest;let edition=match m.edition.as_str(){"community"=>Edition::Community,"commercial"=>Edition::Commercial,_=>return Err(refused())};
        let architectures=m.architectures.iter().map(|v|Architecture::parse(v).map_err(|_|refused())).collect::<Result<Vec<_>>>()?;
        let pins=|value:&Artifact|->Result<Vec<[u8;20]>>{value.cdhashes.iter().map(|text|{let mut out=[0;20];for(index,byte)in out.iter_mut().enumerate(){*byte=u8::from_str_radix(&text[index*2..index*2+2],16).map_err(|_|refused())?;}Ok(out)}).collect()};
        let r=&m.helpers.review;let v=&m.helpers.verifier;
        ExpectedInstalledReview::new(edition,&m.team_id,&m.release,&m.source_sha256,&architectures,
            CapturedReviewPart::new(r.bytes,&r.sha256).map_err(|_|refused())?,CapturedReviewPart::new(v.bytes,&v.sha256).map_err(|_|refused())?,&pins(r)?,&pins(v)?).map_err(|_|refused())
    }
    pub(super) fn installed_application(&self)->Result<milvago_macos_artifact_identity::ExpectedInstalledApplication>{
        use milvago_macos_artifact_identity::{Architecture,Edition,CapturedReviewPart,ExpectedInstalledApplication};
        let a=self.application.as_ref().ok_or_else(refused)?;let m=&self.manifest;
        let edition=match m.edition.as_str(){"community"=>Edition::Community,"commercial"=>Edition::Commercial,_=>return Err(refused())};
        if m.architectures.len()!=1{return Err(refused());}let architecture=Architecture::parse(&m.architectures[0]).map_err(|_|refused())?;
        let pin=|text:&str|->Result<[u8;20]>{if !lower_hash(text,20){return Err(refused());}let mut out=[0;20];for(index,byte)in out.iter_mut().enumerate(){*byte=u8::from_str_radix(&text[index*2..index*2+2],16).map_err(|_|refused())?;}Ok(out)};
        let roles=[&a.artifacts.app,&a.artifacts.safari,&m.helpers.flow];
        let executables=roles.iter().map(|v|CapturedReviewPart::new(v.bytes,&v.sha256).map_err(|_|refused())).collect::<Result<Vec<_>>>()?.try_into().map_err(|_|refused())?;
        if m.agent.cdhashes.len()!=1||a.agent_cdhashes.len()!=2||roles.iter().any(|r|r.cdhashes.len()!=1){return Err(refused());}
        ExpectedInstalledApplication::new(edition,&m.team_id,&m.release,&m.source_sha256,architecture,executables,
            [pin(&a.agent_cdhashes[0])?,pin(&a.agent_cdhashes[1])?],[pin(&roles[0].cdhashes[0])?,pin(&roles[1].cdhashes[0])?,pin(&roles[2].cdhashes[0])?],pin(&m.agent.cdhashes[0])?).map_err(|_|refused())
    }
    pub(super) fn runtime(&self,uid:u32)->Result<Vec<u8>>{
        if uid==0||uid>i32::MAX as u32{return Err(refused());}
        #[derive(Serialize)]struct Pin<'a>{cdhashes:&'a[String]}
        #[derive(Serialize)]struct Pins<'a>{flow:Pin<'a>,review:Pin<'a>,verifier:Pin<'a>}
        #[derive(Serialize)]struct Runtime<'a>{agent:Pin<'a>,edition:&'a str,helpers:Pins<'a>,release:&'a str,schema:u32,service_uid:u32,team_id:&'a str}
        let m=&self.manifest;
        serde_json::to_vec(&Runtime{agent:Pin{cdhashes:&m.agent.cdhashes},edition:&m.edition,helpers:Pins{flow:Pin{cdhashes:&m.helpers.flow.cdhashes},review:Pin{cdhashes:&m.helpers.review.cdhashes},verifier:Pin{cdhashes:&m.helpers.verifier.cdhashes}},release:&m.release,schema:2,service_uid:uid,team_id:&m.team_id}).map_err(|_|refused())
    }
}

#[cfg(test)]
pub(super) fn fixture_request(runtime:&[u8])->Result<Vec<u8>>{
    use ed25519_dalek::{Signer,SigningKey};
    let runtime:serde_json::Value=serde_json::from_slice(runtime)?;
    let artifact=|pins:&serde_json::Value,n:u8|serde_json::json!({"bytes":4096,"sha256":format!("{n:02x}").repeat(32),"cdhashes":pins["cdhashes"]});
    let value=serde_json::json!({"schema":1,"kind":"macos-runtime-release","edition":crate::extension_update::EDITION,"platform":"macos","release":env!("CARGO_PKG_VERSION"),"team_id":runtime["team_id"],"source_sha256":"11".repeat(32),"expires_at":(Timestamp::now()+time::Duration::hours(1)).rfc3339_seconds(),"architectures":["aarch64-apple-darwin"],"agent":artifact(&runtime["agent"],7),"helpers":{"flow":artifact(&runtime["helpers"]["flow"],10),"review":artifact(&runtime["helpers"]["review"],9),"verifier":artifact(&runtime["helpers"]["verifier"],8)}});
    let value:Manifest=serde_json::from_value(value)?;let payload=serde_json::to_vec(&value)?;let key=SigningKey::from_bytes(&[42;32]);let mut message=DOMAIN.to_vec();message.extend_from_slice(&payload);
    let input=Input{release_manifest:Envelope{payload:STANDARD.encode(payload),signature:STANDARD.encode(key.sign(&message).to_bytes())},release_public_key:STANDARD.encode(key.verifying_key().to_bytes()),schema:1};
    serde_json::to_vec(&input).map_err(|_|refused())
}

#[cfg(test)]
pub(super) fn fixture_binary_request(runtime:&[u8],agent:&[u8],verifier:&[u8])->Result<Vec<u8>>{
    use ed25519_dalek::{Signer,SigningKey};
    let mut input:Input=serde_json::from_slice(&fixture_request(runtime)?)?;let mut manifest:Manifest=serde_json::from_slice(&STANDARD.decode(&input.release_manifest.payload)?)?;
    manifest.architectures=vec!["aarch64-apple-darwin".into()];
    for(value,bytes)in [(&mut manifest.agent,agent),(&mut manifest.helpers.verifier,verifier)]{value.bytes=bytes.len()as u64;value.sha256=crate::sha256_hex(bytes);}
    let payload=serde_json::to_vec(&manifest)?;let key=SigningKey::from_bytes(&[42;32]);let mut message=DOMAIN.to_vec();message.extend_from_slice(&payload);
    input.release_manifest=Envelope{payload:STANDARD.encode(payload),signature:STANDARD.encode(key.sign(&message).to_bytes())};serde_json::to_vec(&input).map_err(|_|refused())
}

#[cfg(test)]
#[path="install_macos_runtime_release_tests.rs"]
mod tests;
