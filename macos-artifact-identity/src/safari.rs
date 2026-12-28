//! A Safari capture never supplies Agent authority or signed source provenance.
use super::*;
use serde::Deserialize;

/// Same number as MLV_SAFARI_RESOURCES in identity.h; every closed size follows from it.
pub const SAFARI_RESOURCE_COUNT:usize=34;
pub const SAFARI_RESOURCES:[&str;SAFARI_RESOURCE_COUNT]=[
    "manifest.json","safari-entry.js","safari-background.js","safari-transport.js","safari-policy.js","safari-documents.js","safari-capture.js",
    "restored-values.js","restored-view.js","capture.js","safari-control.js","safari-control-background.js","safari-page-guard.js",
    "detection-runtime.js","detection.js","detection-factory.js","broker.js","policy.js","model-access.js","model-rules.js","adapters.js",
    "safari-popup.html","safari-popup.js","safari-popup-status.js","popup.css","brand.css","appearance.js","blocked.html","blocked.js",
    "milvago-symbol-256.png","milvago-logo-horizontal-inverse.svg","milvago-logo-horizontal-mono-black.svg","Inter-latin.woff2","Inter-OFL.txt",
];
const PINS_LIMIT:usize=16384;
#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub(super) struct NativeSafariExpected{safari:NativeExpected,info:CapturedReviewPart,seal:CapturedReviewPart,resources:[CapturedReviewPart;SAFARI_RESOURCE_COUNT],pins_size:u32,pins_bytes:[u8;PINS_LIMIT]}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins{schema:u32,edition:String,release:String,team_id:String,agent_cdhashes:Vec<String>}
fn expected_pins(raw:&[u8],edition:Edition,team:&str,release:&str)->Result<(),Error>{
    if raw.is_empty()||raw.len()>PINS_LIMIT{return Err(Error::Expected);}
    let p:Pins=serde_json::from_slice(raw).map_err(|_|Error::Expected)?;
    let name=if edition==Edition::Community{"community"}else{"commercial"};
    if p.schema!=1||p.edition!=name||p.release!=release||p.team_id!=team||!(1..=4).contains(&p.agent_cdhashes.len())
        ||p.agent_cdhashes.iter().any(|h|h.len()!=40||h==&"00".repeat(20)||!h.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)))
        ||p.agent_cdhashes.windows(2).any(|v|v[0]>=v[1]){return Err(Error::Expected);}
    let canonical=serde_json::json!({"schema":1,"edition":name,"release":release,"team_id":team,"agent_cdhashes":p.agent_cdhashes});
    if serde_json::to_vec(&canonical).map_err(|_|Error::Expected)?.as_slice()!=raw{return Err(Error::Expected);}Ok(())
}

/// Independent post-sign byte captures plus coordinator context. The source
/// reference is not present in Safari's current signed Info and is not proven.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedSafariBundle{native:NativeSafariExpected,safari:ExpectedAgent}
impl ExpectedSafariBundle{
    pub(super) fn native_expected(&self)->NativeSafariExpected{self.native.clone()}
    pub(super) fn identity_expected(&self)->&NativeExpected{&self.native.safari}
    pub(super) fn captured_bytes(&self)->u64{self.native.safari.bytes+self.native.info.bytes()+self.native.seal.bytes()+self.native.resources.iter().map(|p|p.bytes()).sum::<u64>()}
    pub(super) fn agent_pins_bytes(&self)->&[u8]{&self.native.pins_bytes[..self.native.pins_size as usize]}
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architectures:&[Architecture],executable:CapturedReviewPart,info:CapturedReviewPart,seal:CapturedReviewPart,resources:[CapturedReviewPart;SAFARI_RESOURCE_COUNT],pins:&[u8])->Result<Self,Error>{
        expected_pins(pins,edition,team,release)?;
        let resource_size=resources.iter().map(|p|p.bytes()).sum::<u64>();
        if info.bytes()>16384||seal.bytes()>2097152||resources.iter().any(|p|p.bytes()>2097152)||resource_size>16777216
            ||executable.bytes()+info.bytes()+seal.bytes()+resource_size>LIMIT{return Err(Error::Expected);}
        let mut safari=ExpectedAgent::new(edition,team,release,source,"milvago-safari-extension",false,architectures,executable.bytes(),&hex(executable.sha256()))?;
        safari.native.profile=5;
        let mut bytes=[0;PINS_LIMIT];bytes[..pins.len()].copy_from_slice(pins);
        let native=NativeSafariExpected{safari:safari.native.clone(),info,seal,resources,pins_size:pins.len()as u32,pins_bytes:bytes};
        Ok(Self{native,safari})
    }
}

/// Static Developer-ID/CMS/code/resource observation only. It has no conversion
/// into Agent observations, live-process authority, release or install permits.
#[derive(Debug)]
pub struct SignedSafariBundleObservation{expected:ExpectedSafariBundle,safari:SignedAgentObservation}
impl SignedSafariBundleObservation{
    pub(super) fn runtime_agent_pins(&self)->Result<Vec<String>,Error>{
        serde_json::from_slice::<Pins>(self.expected.agent_pins_bytes()).map(|value|value.agent_cdhashes).map_err(|_|Error::Expected)
    }
    pub fn matches(&self,expected:&ExpectedSafariBundle)->bool{self.expected==*expected&&self.safari.matches(&expected.safari)}
    pub fn architectures(&self)->&[ArchitectureHash]{self.safari.architectures()}
    pub fn executable_bytes(&self)->u64{self.safari.bytes()}
    pub fn executable_sha256(&self)->&[u8;32]{self.safari.sha256()}
    pub fn info(&self)->&CapturedReviewPart{&self.expected.native.info}
    pub fn resource_seal(&self)->&CapturedReviewPart{&self.expected.native.seal}
    pub fn resources(&self)->&[CapturedReviewPart;SAFARI_RESOURCE_COUNT]{&self.expected.native.resources}
}
pub(super) fn admit_safari(expected:&ExpectedSafariBundle,facts:NativeObservation)->Result<SignedSafariBundleObservation,Error>{
    Ok(SignedSafariBundleObservation{expected:expected.clone(),safari:admit(&expected.safari,facts)?})
}
#[cfg(test)]
pub(super) fn set_runtime_fixture_flags(value:&mut SignedSafariBundleObservation,flags:u32){for architecture in &mut value.safari.architectures{architecture.flags=flags;}}

/// A standalone private read-only APFS capture is mandatory. Never run this
/// against an active installed appex or infer source provenance from its report.
pub fn inspect_safari_bundle(expected:&ExpectedSafariBundle,path:&Path)->Result<SignedSafariBundleObservation,Error>{
    if path.file_name()!=Some(std::ffi::OsStr::new("Milvago Safari.appex")){return Err(Error::Expected);}
    let path=checked_path(path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_safari_bundle(path:*const std::ffi::c_char,expected:*const NativeSafariExpected,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();
        native_result(unsafe{mlv_identity_inspect_safari_bundle(path.as_ptr(),&expected.native,&mut facts)})?;
        admit_safari(expected,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(expected,path);Err(Error::Unavailable)}
}

#[cfg(test)]
mod tests;

/// Prepared before-sign payload, not evidence of a compiler or signer job.
#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedUnsignedSafariBundle{info:CapturedReviewPart,executable:CapturedReviewPart,resources:[CapturedReviewPart;SAFARI_RESOURCE_COUNT]}
impl ExpectedUnsignedSafariBundle{
    pub fn new(executable:CapturedReviewPart,info:CapturedReviewPart,resources:[CapturedReviewPart;SAFARI_RESOURCE_COUNT])->Result<Self,Error>{
        let total=resources.iter().map(|p|p.bytes()).sum::<u64>();
        if executable.bytes()<64||info.bytes()>16384||resources.iter().any(|p|p.bytes()>2097152)||total>16777216
            ||executable.bytes()+info.bytes()+total>LIMIT{return Err(Error::Expected);}
        Ok(Self{info,executable,resources})
    }
    pub fn executable(&self)->&CapturedReviewPart{&self.executable}
    pub fn info(&self)->&CapturedReviewPart{&self.info}
    pub fn resources(&self)->&[CapturedReviewPart;SAFARI_RESOURCE_COUNT]{&self.resources}
    pub(super) fn compatible(&self,expected:&ExpectedSafariBundle)->bool{
        expected.native.safari.count==1&&self.executable.bytes()<expected.native.safari.bytes
            &&self.info==expected.native.info&&self.resources==expected.native.resources
    }
}

#[derive(Debug)]
pub struct SignedSafariBundleBuildObservation{signed:SignedSafariBundleObservation,unsigned:ExpectedUnsignedSafariBundle}
impl SignedSafariBundleBuildObservation{
    pub fn signed(&self)->&SignedSafariBundleObservation{&self.signed}
    pub fn unsigned(&self)->&ExpectedUnsignedSafariBundle{&self.unsigned}
    pub fn matches(&self,expected:&ExpectedSafariBundle,unsigned:&ExpectedUnsignedSafariBundle)->bool{self.signed.matches(expected)&&self.unsigned==*unsigned}
}
fn admit_safari_build(expected:&ExpectedSafariBundle,unsigned:&ExpectedUnsignedSafariBundle,facts:NativeObservation)->Result<SignedSafariBundleBuildObservation,Error>{
    if !unsigned.compatible(expected){return Err(Error::Expected);}
    Ok(SignedSafariBundleBuildObservation{signed:admit_safari(expected,facts)?,unsigned:unsigned.clone()})
}

/// Retains both private read-only APFS captures. Only an added resource seal
/// and a bounded thin executable signing allocation may differ. No source,
/// compiler/signer operation, Agent-pin or install authority is established.
pub fn inspect_safari_bundle_build(expected:&ExpectedSafariBundle,unsigned:&ExpectedUnsignedSafariBundle,input_path:&Path,signed_path:&Path)->Result<SignedSafariBundleBuildObservation,Error>{
    if !unsigned.compatible(expected)||input_path==signed_path{return Err(Error::Expected);}
    for path in [input_path,signed_path]{if path.file_name()!=Some(std::ffi::OsStr::new("Milvago Safari.appex")){return Err(Error::Expected);}}
    let input=checked_path(input_path)?;let signed=checked_path(signed_path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_safari_build(input:*const std::ffi::c_char,signed:*const std::ffi::c_char,expected:*const NativeSafariExpected,unsigned:*const ExpectedUnsignedSafariBundle,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();
        native_result(unsafe{mlv_identity_inspect_safari_build(input.as_ptr(),signed.as_ptr(),&expected.native,unsigned,&mut facts)})?;
        admit_safari_build(expected,unsigned,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(input,signed);Err(Error::Unavailable)}
}
