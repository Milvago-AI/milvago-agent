//! Factory observations of immutable signed executable artifacts, never live-process
//! authority, source provenance, notarization or permission to sign or install.
#![cfg_attr(not(target_os = "macos"), allow(dead_code))]
use std::{ffi::CString,path::Path};
mod correspondence;
mod verifier;
mod review;
mod provider;
mod safari;
mod application;
mod application_agent;
mod runtime_release;
mod installed;
mod release_location;
pub use release_location::{ReleaseLocation,ReleaseStage};
pub use installed::{ReleaseBinaryObservation,inspect_release_binary};
pub use installed_review::{ReleaseReviewObservation,inspect_release_review};
pub use installed_application::{ReleaseApplicationObservation,inspect_release_application};
mod installed_review;
mod installed_application;
pub use installed_application::{ExpectedInstalledApplication,ApplicationFile,ApplicationSourcePart,ApplicationSourceObservation,InstalledApplicationObservation,inspect_application_source,inspect_installed_application};
pub use installed_application::{APPLICATION_NODES,APPLICATION_FILES,APPLICATION_RESOURCES,APPLICATION_EXECUTABLES,ApplicationNode,StagedApplicationObservation,inspect_staged_application,ApplicationsParentObservation,inspect_applications_parent};
pub use installed_application::{ReplacementApplicationObservation,inspect_replacement_application};
pub use installed_application::{ApplicationOperationalInput,BrowserRolePins,APPLICATION_EXPECTED_BYTES};
pub use installed_application::ApplicationRetirementRequest;
pub use installed_review::{ExpectedInstalledReview,InstalledReviewObservation,inspect_installed_review};
pub use installed_review::{ReviewFile,ReviewSourcePart,ReviewSourceObservation,inspect_review_source};
pub use installed::{ExpectedInstalledBinary,InstalledBinaryRole,InstalledBinaryObservation,inspect_installed_binary};
pub use installed::{BinarySourceObservation,inspect_binary_source};
pub use runtime_release::{RuntimeReleaseContext,RuntimeReleaseSigningRequest,prepare_runtime_release};
pub use runtime_release::{ApplicationRuntimeReleaseSigningRequest,prepare_application_runtime_release};
pub use application::{ExpectedApplicationBundle,SignedApplicationBundleObservation,inspect_application_bundle};
pub use application::{ExpectedUnsignedApplicationBundle,SignedApplicationBundleBuildObservation,inspect_application_bundle_build};
pub use safari::{ExpectedSafariBundle,SignedSafariBundleObservation,inspect_safari_bundle,SAFARI_RESOURCES,SAFARI_RESOURCE_COUNT,ExpectedUnsignedSafariBundle,SignedSafariBundleBuildObservation,inspect_safari_bundle_build};
pub use provider::{ExpectedProviderBundle,SignedProviderBundleObservation,inspect_provider_bundle,ExpectedUnsignedProviderBundle,SignedProviderBundleBuildObservation,inspect_provider_bundle_build};
pub use review::{CapturedReviewPart,ExpectedReviewBundle,SignedReviewBundleObservation,inspect_review_bundle,ExpectedUnsignedReviewBundle,SignedReviewBundleBuildObservation,inspect_review_bundle_build};
pub use verifier::{ExpectedVerifier,ExpectedUnsignedVerifier,SignedVerifierObservation,SignedVerifierBuildObservation,inspect_verifier,inspect_verifier_build};
pub use correspondence::{ExpectedUnsignedAgent,SignedAgentBuildObservation,inspect_build};
pub use application_agent::{ExpectedApplicationAgentPins,ApplicationAgentPinInput,prepare_application_agent_pins,APPLICATION_AGENT_PIN_BYTES};

#[cfg(target_os="macos")]
pub fn legacy_service_status(path:&Path)->Result<i32,Error>{
    use std::os::unix::ffi::OsStrExt;
    unsafe extern "C" {fn mlv_legacy_service_status(path:*const std::ffi::c_char)->i32;}
    let path=CString::new(path.as_os_str().as_bytes()).map_err(|_|Error::Expected)?;
    let status=unsafe{mlv_legacy_service_status(path.as_ptr())};
    if (0..=3).contains(&status){Ok(status)}else{Err(Error::Unavailable)}
}

const LIMIT:u64=128*1024*1024;
const ARM:u32=0x0100_000c;
const INTEL:u32=0x0100_0007;
const RUNTIME:u32=0x1_0000;

#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Error{Expected,Unavailable,Snapshot,Signature,Metadata,Architecture}
impl Error{
    pub fn code(self)->&'static str{match self{Self::Expected=>"invalid_expected_identity",Self::Unavailable=>"native_macos_required",Self::Snapshot=>"immutable_snapshot_refused",Self::Signature=>"signature_refused",Self::Metadata=>"signed_metadata_refused",Self::Architecture=>"architecture_refused"}}
}
#[derive(Debug,Clone,Copy,PartialEq,Eq)]
pub enum Edition{Community,Commercial}
#[derive(Debug,Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
pub enum Architecture{Arm64,Intel64}
impl Architecture{
    pub fn parse(text:&str)->Result<Self,Error>{match text{"aarch64-apple-darwin"=>Ok(Self::Arm64),"x86_64-apple-darwin"=>Ok(Self::Intel64),_=>Err(Error::Expected)}}
    pub fn target(self)->&'static str{match self{Self::Arm64=>"aarch64-apple-darwin",Self::Intel64=>"x86_64-apple-darwin"}}
    fn cpu(self)->u32{match self{Self::Arm64=>ARM,Self::Intel64=>INTEL}}
}

// These fields are expected coordinator inputs, not facts supplied by the file.
// The signed-byte digest must come from the actual independent post-sign capture.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedAgent{native:NativeExpected,architectures:Vec<Architecture>}
impl ExpectedAgent{
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,binary:&str,proxy:bool,architectures:&[Architecture],bytes:u64,sha256:&str)->Result<Self,Error>{
        if team.len()!=10||!team.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())
            ||!release_valid(release)||binary.is_empty()||binary.len()>64||!binary.as_bytes()[0].is_ascii_lowercase()
            ||!binary.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"_-".contains(&b))
            ||!(1..=2).contains(&architectures.len())||!(33..=LIMIT).contains(&bytes){return Err(Error::Expected);}
        let source=hex32(source)?;let hash=hex32(sha256)?;
        let mut arches=architectures.to_vec();arches.sort();
        if arches.windows(2).any(|pair|pair[0]==pair[1]){return Err(Error::Expected);}
        let mut native=NativeExpected::default();
        copy(&mut native.team,team);copy(&mut native.release,release);copy(&mut native.source,&hex(&source));copy(&mut native.binary,binary);
        native.edition=match edition{Edition::Community=>0,Edition::Commercial=>1};native.profile=u32::from(proxy);native.count=arches.len()as u32;native.bytes=bytes;native.sha256=hash;
        for(index,architecture)in arches.iter().enumerate(){native.cpus[index]=architecture.cpu();}
        Ok(Self{native,architectures:arches})
    }
}
fn copy<const N:usize>(to:&mut[u8;N],text:&str){to[..text.len()].copy_from_slice(text.as_bytes());}
fn release_valid(text:&str)->bool{
    if text.len()>23{return false;}
    let parts:Vec<_>=text.split('.').collect();parts.len()==3&&parts.iter().all(|p|!p.is_empty()&&p.bytes().all(|v|v.is_ascii_digit())&&(p.len()==1||!p.starts_with('0'))&&p.parse::<u16>().is_ok())
}
fn hex32(text:&str)->Result<[u8;32],Error>{
    if text.len()!=64||!text.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b)){return Err(Error::Expected);}
    let mut result=[0;32];for(index,byte)in result.iter_mut().enumerate(){*byte=u8::from_str_radix(&text[index*2..index*2+2],16).map_err(|_|Error::Expected)?;}
    if result==[0;32]{return Err(Error::Expected);}Ok(result)
}
pub fn hex(bytes:&[u8])->String{const TABLE:&[u8;16]=b"0123456789abcdef";let mut result=String::with_capacity(bytes.len()*2);for byte in bytes{result.push(TABLE[(byte>>4)as usize]as char);result.push(TABLE[(byte&15)as usize]as char);}result}

#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
struct NativeExpected{team:[u8;11],release:[u8;24],source:[u8;65],binary:[u8;65],edition:u32,profile:u32,count:u32,cpus:[u32;2],bytes:u64,sha256:[u8;32]}
impl Default for NativeExpected{fn default()->Self{Self{team:[0;11],release:[0;24],source:[0;65],binary:[0;65],edition:0,profile:0,count:0,cpus:[0;2],bytes:0,sha256:[0;32]}}}
#[repr(C)]
#[derive(Clone,Copy,Default)]
struct NativeSlice{cpu:u32,algorithm:u32,flags:u32,cdhash:[u8;20]}
#[repr(C)]
#[derive(Default)]
struct NativeObservation{bytes:u64,sha256:[u8;32],count:u32,slices:[NativeSlice;2]}

#[derive(Debug)]
pub struct ArchitectureHash{architecture:Architecture,algorithm:u32,flags:u32,cdhash:[u8;20]}
impl ArchitectureHash{
    pub fn architecture(&self)->Architecture{self.architecture}
    pub fn digest_algorithm(&self)->u32{self.algorithm}
    pub fn cdhash(&self)->&[u8;20]{&self.cdhash}
    pub fn signing_flags(&self)->u32{self.flags}
}
/// An immutable identity observation bound to the signed file's bytes. It is
/// not permission to reopen a path, publish pins, sign, install or claim source
/// correspondence. No deserializer or public constructor accepts claimed facts.
#[derive(Debug)]
pub struct SignedAgentObservation{bytes:u64,sha256:[u8;32],architectures:Vec<ArchitectureHash>,expected:ExpectedAgent}
impl SignedAgentObservation{
    pub fn bytes(&self)->u64{self.bytes}
    pub fn sha256(&self)->&[u8;32]{&self.sha256}
    pub fn architectures(&self)->&[ArchitectureHash]{&self.architectures}
    pub fn matches(&self,expected:&ExpectedAgent)->bool{self.expected==*expected}
}
fn admit(expected:&ExpectedAgent,facts:NativeObservation)->Result<SignedAgentObservation,Error>{
    if facts.count!=expected.native.count||facts.bytes!=expected.native.bytes||facts.sha256!=expected.native.sha256{return Err(Error::Snapshot);}
    let mut values=Vec::new();
    for(index,architecture)in expected.architectures.iter().copied().enumerate(){
        let value=facts.slices[index];
        if value.cpu!=architecture.cpu(){return Err(Error::Architecture);}
        if !matches!(value.algorithm,2|4)||value.flags&RUNTIME==0||value.flags&2!=0||value.cdhash==[0;20]{return Err(Error::Signature);}
        values.push(ArchitectureHash{architecture,algorithm:value.algorithm,flags:value.flags,cdhash:value.cdhash});
    }
    Ok(SignedAgentObservation{bytes:facts.bytes,sha256:facts.sha256,architectures:values,expected:expected.clone()})
}

/// Run only inside the macOS verification sandbox with an APFS read-only,
/// private standalone Agent file and independent capture digest. The native API
/// reopens paths, so the coordinator must prevent all concurrent modification.
pub fn inspect(expected:&ExpectedAgent,path:&Path)->Result<SignedAgentObservation,Error>{
    let path=checked_path(path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect(path:*const std::ffi::c_char,expected:*const NativeExpected,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();
        let result=unsafe{mlv_identity_inspect(path.as_ptr(),&expected.native,&mut facts)};
        native_result(result)?;
        admit(expected,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(expected,path);Err(Error::Unavailable)}
}
fn checked_path(path:&Path)->Result<CString,Error>{
    let text=path.to_str().ok_or(Error::Expected)?;
    if !text.starts_with('/')||text.len()>1023||text.split('/').skip(1).any(|part|part.is_empty()||matches!(part,"."|".."))||!text.bytes().all(|b|(32..=126).contains(&b)){return Err(Error::Expected);}
    CString::new(text).map_err(|_|Error::Expected)
}
#[cfg(target_os="macos")]
fn native_result(result:i32)->Result<(),Error>{if result==0{Ok(())}else{Err(match result{1=>Error::Snapshot,2=>Error::Signature,3=>Error::Metadata,4=>Error::Architecture,_=>Error::Unavailable})}}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod review_fixtures;

#[cfg(test)]
mod provider_fixtures;

#[cfg(test)]
mod safari_fixtures;
