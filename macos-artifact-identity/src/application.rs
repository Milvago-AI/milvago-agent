//! A complete containing-app capture is never Agent or installation authority.
use super::*;
use super::{provider::NativeProviderExpected,safari::NativeSafariExpected};

#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
struct NativeApplicationExpected{application:NativeExpected,info:CapturedReviewPart,profile:CapturedReviewPart,seal:CapturedReviewPart,locales:[CapturedReviewPart;8],safari:NativeSafariExpected,provider:NativeProviderExpected,root_agent_pins:[u8;128]}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedApplicationBundle{native:NativeApplicationExpected,application:ExpectedAgent,safari:ExpectedSafariBundle,provider:ExpectedProviderBundle,root_agent_pins:ExpectedApplicationAgentPins}
fn context(a:&NativeExpected,b:&NativeExpected)->bool{a.team==b.team&&a.release==b.release&&a.source==b.source&&a.edition==b.edition&&a.count==b.count&&a.cpus==b.cpus}
impl ExpectedApplicationBundle{
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architectures:&[Architecture],executable:CapturedReviewPart,info:CapturedReviewPart,profile:CapturedReviewPart,seal:CapturedReviewPart,locales:[CapturedReviewPart;8],safari:ExpectedSafariBundle,provider:ExpectedProviderBundle,root_agent_pins:ExpectedApplicationAgentPins)->Result<Self,Error>{
        if architectures.len()!=1{return Err(Error::Architecture);}
        let pins=ExpectedApplicationAgentPins::new(edition,team,release,source,architectures[0],*root_agent_pins.agent_cdhash())?;
        if pins!=root_agent_pins{return Err(Error::Metadata);}
        if executable.bytes()>64*1024*1024||info.bytes()>65536||profile.bytes()>1048576||seal.bytes()>2097152
            ||locales.iter().enumerate().any(|(i,p)|p.bytes()>if i%2==0{65536}else{4096})
            ||safari.identity_expected().bytes>64*1024*1024||provider.identity_expected().bytes>64*1024*1024{return Err(Error::Expected);}
        let total=executable.bytes()+info.bytes()+profile.bytes()+seal.bytes()+locales.iter().map(|p|p.bytes()).sum::<u64>()+safari.captured_bytes()+provider.captured_bytes();
        if total>LIMIT{return Err(Error::Expected);}
        let mut application=ExpectedAgent::new(edition,team,release,source,"milvago-safari-app",false,architectures,executable.bytes(),&hex(executable.sha256()))?;
        application.native.profile=6;
        if !context(&application.native,safari.identity_expected())||!context(&application.native,provider.identity_expected()){return Err(Error::Expected);}
        let safari_pins:serde_json::Value=serde_json::from_slice(safari.agent_pins_bytes()).map_err(|_|Error::Expected)?;
        let provider_pins:serde_json::Value=serde_json::from_slice(provider.agent_pins_bytes()).map_err(|_|Error::Expected)?;
        let left=safari_pins.get("agent_cdhashes").and_then(serde_json::Value::as_array).ok_or(Error::Expected)?;
        let right=provider_pins.get("agent").and_then(|p|p.get("cdhashes")).and_then(serde_json::Value::as_array).ok_or(Error::Expected)?;
        let selected=hex(root_agent_pins.agent_cdhash());
        if left!=right||!left.iter().any(|p|p.as_str()==Some(selected.as_str())){return Err(Error::Expected);}
        let native=NativeApplicationExpected{application:application.native.clone(),info,profile,seal,locales,safari:safari.native_expected(),provider:provider.native_expected(),root_agent_pins:*root_agent_pins.encoded()};
        Ok(Self{native,application,safari,provider,root_agent_pins})
    }
    fn name(&self)->&'static str{if self.native.application.edition==0{"Milvago Community.app"}else{"Milvago Enterprise.app"}}
}

/// Static signatures of the outer app and both fixed nested children. No
/// source/signer provenance, profile authorization or live runtime is observed.
#[derive(Debug)]
pub struct SignedApplicationBundleObservation{expected:ExpectedApplicationBundle,application:SignedAgentObservation,safari:SignedSafariBundleObservation,provider:SignedProviderBundleObservation}
impl SignedApplicationBundleObservation{
    pub fn root_agent_pins(&self)->&ExpectedApplicationAgentPins{&self.expected.root_agent_pins}
    pub fn matches(&self,expected:&ExpectedApplicationBundle)->bool{self.expected==*expected&&self.application.matches(&expected.application)&&self.safari.matches(&expected.safari)&&self.provider.matches(&expected.provider)}
    pub fn architectures(&self)->&[ArchitectureHash]{self.application.architectures()}
    pub fn executable_bytes(&self)->u64{self.application.bytes()}
    pub fn executable_sha256(&self)->&[u8;32]{self.application.sha256()}
    pub fn info(&self)->&CapturedReviewPart{&self.expected.native.info}
    pub fn provisioning_profile(&self)->&CapturedReviewPart{&self.expected.native.profile}
    pub fn resource_seal(&self)->&CapturedReviewPart{&self.expected.native.seal}
    pub fn locales(&self)->&[CapturedReviewPart;8]{&self.expected.native.locales}
    pub fn safari(&self)->&SignedSafariBundleObservation{&self.safari}
    pub fn provider(&self)->&SignedProviderBundleObservation{&self.provider}
}
fn admit_application(expected:&ExpectedApplicationBundle,facts:[NativeObservation;3])->Result<SignedApplicationBundleObservation,Error>{
    let[application,safari,provider]=facts;
    Ok(SignedApplicationBundleObservation{expected:expected.clone(),application:admit(&expected.application,application)?,safari:super::safari::admit_safari(&expected.safari,safari)?,provider:super::provider::admit_provider(&expected.provider,provider)?})
}

/// Requires the full fixed edition app in an independent private read-only
/// APFS capture, inside the mandatory bounded offline verification sandbox.
pub fn inspect_application_bundle(expected:&ExpectedApplicationBundle,path:&Path)->Result<SignedApplicationBundleObservation,Error>{
    if path.file_name()!=Some(std::ffi::OsStr::new(expected.name())){return Err(Error::Expected);}
    let path=checked_path(path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_application_bundle(path:*const std::ffi::c_char,expected:*const NativeApplicationExpected,output:*mut NativeObservation)->i32;}
        let mut facts:[NativeObservation;3]=std::array::from_fn(|_|NativeObservation::default());
        native_result(unsafe{mlv_identity_inspect_application_bundle(path.as_ptr(),&expected.native,facts.as_mut_ptr())})?;
        admit_application(expected,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(expected,path);Err(Error::Unavailable)}
}

#[cfg(test)]
mod tests;

/// Prepared whole-app bytes. This captures no compiler, signer or release authority.
#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedUnsignedApplicationBundle{info:CapturedReviewPart,executable:CapturedReviewPart,profile:CapturedReviewPart,locales:[CapturedReviewPart;8],safari:ExpectedUnsignedSafariBundle,provider:ExpectedUnsignedProviderBundle}
impl ExpectedUnsignedApplicationBundle{
    pub fn new(executable:CapturedReviewPart,info:CapturedReviewPart,profile:CapturedReviewPart,locales:[CapturedReviewPart;8],safari:ExpectedUnsignedSafariBundle,provider:ExpectedUnsignedProviderBundle)->Result<Self,Error>{
        if executable.bytes()<64||executable.bytes()>67108864||info.bytes()>65536||profile.bytes()>1048576
            ||locales.iter().enumerate().any(|(i,p)|p.bytes()>if i%2==0{65536}else{4096})
            ||safari.executable().bytes()>67108864||provider.executable().bytes()>67108864{return Err(Error::Expected);}
        let total=executable.bytes()+info.bytes()+profile.bytes()+locales.iter().map(|p|p.bytes()).sum::<u64>()
            +safari.executable().bytes()+safari.info().bytes()+safari.resources().iter().map(|p|p.bytes()).sum::<u64>()
            +provider.executable().bytes()+provider.info().bytes()+provider.pins().bytes()+provider.provisioning_profile().bytes()+provider.locales().iter().map(|p|p.bytes()).sum::<u64>();
        if total>LIMIT{return Err(Error::Expected);}Ok(Self{info,executable,profile,locales,safari,provider})
    }
    pub fn executable(&self)->&CapturedReviewPart{&self.executable}
    pub fn info(&self)->&CapturedReviewPart{&self.info}
    pub fn provisioning_profile(&self)->&CapturedReviewPart{&self.profile}
    pub fn locales(&self)->&[CapturedReviewPart;8]{&self.locales}
    pub fn safari(&self)->&ExpectedUnsignedSafariBundle{&self.safari}
    pub fn provider(&self)->&ExpectedUnsignedProviderBundle{&self.provider}
    fn compatible(&self,expected:&ExpectedApplicationBundle)->bool{
        expected.native.application.count==1&&self.executable.bytes()<expected.native.application.bytes
            &&self.info==expected.native.info&&self.profile==expected.native.profile&&self.locales==expected.native.locales
            &&self.safari.compatible(&expected.safari)&&self.provider.compatible(&expected.provider)
    }
}
#[derive(Debug)]
pub struct SignedApplicationBundleBuildObservation{signed:SignedApplicationBundleObservation,unsigned:ExpectedUnsignedApplicationBundle}
impl SignedApplicationBundleBuildObservation{
    pub(super) fn runtime_context(&self)->&NativeExpected{&self.signed.expected.native.application}
    pub(super) fn runtime_safari_context(&self)->&NativeExpected{self.signed.expected.safari.identity_expected()}
    pub(super) fn runtime_provider_matches(&self,provider:&SignedProviderBundleBuildObservation)->bool{
        provider.matches_nested(self.signed.provider(),self.unsigned.provider())
    }
    pub fn signed(&self)->&SignedApplicationBundleObservation{&self.signed}
    pub fn unsigned(&self)->&ExpectedUnsignedApplicationBundle{&self.unsigned}
    pub fn matches(&self,expected:&ExpectedApplicationBundle,unsigned:&ExpectedUnsignedApplicationBundle)->bool{self.signed.matches(expected)&&self.unsigned==*unsigned}
}
fn admit_application_build(expected:&ExpectedApplicationBundle,unsigned:&ExpectedUnsignedApplicationBundle,facts:[NativeObservation;3])->Result<SignedApplicationBundleBuildObservation,Error>{
    if !unsigned.compatible(expected){return Err(Error::Expected);}
    Ok(SignedApplicationBundleBuildObservation{signed:admit_application(expected,facts)?,unsigned:unsigned.clone()})
}

/// Compare two retained complete captures, then validate all three signed roles.
/// This proves bounded byte correspondence, never provenance or install permission.
pub fn inspect_application_bundle_build(expected:&ExpectedApplicationBundle,unsigned:&ExpectedUnsignedApplicationBundle,input_path:&Path,signed_path:&Path)->Result<SignedApplicationBundleBuildObservation,Error>{
    if !unsigned.compatible(expected)||input_path==signed_path{return Err(Error::Expected);}
    for path in [input_path,signed_path]{if path.file_name()!=Some(std::ffi::OsStr::new(expected.name())){return Err(Error::Expected);}}
    let input=checked_path(input_path)?;let signed=checked_path(signed_path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_application_build(input:*const std::ffi::c_char,signed:*const std::ffi::c_char,expected:*const NativeApplicationExpected,unsigned:*const ExpectedUnsignedApplicationBundle,output:*mut NativeObservation)->i32;}
        let mut facts:[NativeObservation;3]=std::array::from_fn(|_|NativeObservation::default());
        native_result(unsafe{mlv_identity_inspect_application_build(input.as_ptr(),signed.as_ptr(),&expected.native,unsigned,facts.as_mut_ptr())})?;
        admit_application_build(expected,unsigned,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(input,signed);Err(Error::Unavailable)}
}

#[cfg(test)]
pub(super) fn runtime_fixture(expected:&ExpectedApplicationBundle,unsigned:&ExpectedUnsignedApplicationBundle,hashes:[u8;3])->SignedApplicationBundleBuildObservation{
    let roles=[&expected.native.application,expected.safari.identity_expected(),expected.provider.identity_expected()];
    let facts=std::array::from_fn(|role|{let e=roles[role];let mut value=NativeObservation{bytes:e.bytes,sha256:e.sha256,count:e.count,..Default::default()};
        for i in 0..e.count as usize{value.slices[i]=NativeSlice{cpu:e.cpus[i],algorithm:2,flags:0x12000,cdhash:[hashes[role];20]};}value});
    admit_application_build(expected,unsigned,facts).unwrap()
}
#[cfg(test)]
pub(super) fn set_runtime_fixture_flags(value:&mut SignedApplicationBundleBuildObservation,role:usize,flags:u32){
    if role==0{for architecture in &mut value.signed.application.architectures{architecture.flags=flags;}}
    else if role==1{super::safari::set_runtime_fixture_flags(&mut value.signed.safari,flags);}
}
