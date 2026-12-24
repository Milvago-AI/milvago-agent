//! A signed Provider capture is distinct from Agent authority and native launch.
use super::*;
use serde::Deserialize;

const PINS_LIMIT:usize=8192;
#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub(super) struct NativeProviderExpected{provider:NativeExpected,info:CapturedReviewPart,pins:CapturedReviewPart,profile:CapturedReviewPart,seal:CapturedReviewPart,locales:[CapturedReviewPart;4],pins_size:u32,pins_bytes:[u8;PINS_LIMIT]}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pins{schema:u32,edition:String,release:String,team_id:String,agent:Pin}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin{cdhashes:Vec<String>}
fn expected_pins(raw:&[u8],edition:Edition,team:&str,release:&str)->Result<(),Error>{
    if raw.is_empty()||raw.len()>PINS_LIMIT{return Err(Error::Expected);}
    let value:Pins=serde_json::from_slice(raw).map_err(|_|Error::Expected)?;
    let name=match edition{Edition::Community=>"community",Edition::Commercial=>"commercial"};
    if value.schema!=1||value.edition!=name||value.team_id!=team||value.release!=release||!(1..=4).contains(&value.agent.cdhashes.len()){return Err(Error::Expected);}
    let mut seen=std::collections::BTreeSet::new();
    for hash in &value.agent.cdhashes{
        if hash.len()!=40||!hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))||hash==&"00".repeat(20)||!seen.insert(hash){return Err(Error::Expected);}
    }
    let canonical=serde_json::json!({"schema":1,"edition":name,"release":release,"team_id":team,"agent":{"cdhashes":value.agent.cdhashes}});
    if serde_json::to_vec(&canonical).map_err(|_|Error::Expected)?.as_slice()!=raw{return Err(Error::Expected);}Ok(())
}

/// Independent capture expectations for nine Provider files. The opaque Apple
/// profile is an expected byte capture, never a parsed authorization claim.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedProviderBundle{native:NativeProviderExpected,provider:ExpectedAgent}
impl ExpectedProviderBundle{
    pub(super) fn native_expected(&self)->NativeProviderExpected{self.native.clone()}
    pub(super) fn identity_expected(&self)->&NativeExpected{&self.native.provider}
    pub(super) fn captured_bytes(&self)->u64{self.native.provider.bytes+self.native.info.bytes()+self.native.pins.bytes()+self.native.profile.bytes()+self.native.seal.bytes()+self.native.locales.iter().map(|p|p.bytes()).sum::<u64>()}
    pub(super) fn agent_pins_bytes(&self)->&[u8]{&self.native.pins_bytes[..self.native.pins_size as usize]}
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architectures:&[Architecture],executable:CapturedReviewPart,info:CapturedReviewPart,pins:CapturedReviewPart,pins_bytes:&[u8],profile:CapturedReviewPart,seal:CapturedReviewPart,locales:[CapturedReviewPart;4])->Result<Self,Error>{
        expected_pins(pins_bytes,edition,team,release)?;
        if info.bytes()>65536||pins.bytes()!=pins_bytes.len()as u64||profile.bytes()>1024*1024||seal.bytes()>2*1024*1024||locales.iter().any(|p|p.bytes()>4096){return Err(Error::Expected);}
        let total=executable.bytes()+info.bytes()+pins.bytes()+profile.bytes()+seal.bytes()+locales.iter().map(|p|p.bytes()).sum::<u64>();
        if total>LIMIT{return Err(Error::Expected);}
        let mut provider=ExpectedAgent::new(edition,team,release,source,"milvago-network-proxy",false,architectures,executable.bytes(),&hex(executable.sha256()))?;
        provider.native.profile=4;
        let mut bytes=[0;PINS_LIMIT];bytes[..pins_bytes.len()].copy_from_slice(pins_bytes);
        let native=NativeProviderExpected{provider:provider.native.clone(),info,pins,profile,seal,locales,pins_size:pins_bytes.len()as u32,pins_bytes:bytes};
        Ok(Self{native,provider})
    }
    fn name(&self)->&'static str{if self.native.provider.edition==0{"ai.milvago.community.network-proxy.systemextension"}else{"ai.milvago.commercial.network-proxy.systemextension"}}
}

/// Native Developer-ID/code/resource observation. This does not prove Apple
/// profile authorization, notarization, source provenance or permission to run.
#[derive(Debug)]
pub struct SignedProviderBundleObservation{expected:ExpectedProviderBundle,provider:SignedAgentObservation}
impl SignedProviderBundleObservation{
    pub fn matches(&self,expected:&ExpectedProviderBundle)->bool{self.expected==*expected&&self.provider.matches(&expected.provider)}
    pub fn architectures(&self)->&[ArchitectureHash]{self.provider.architectures()}
    pub fn executable_bytes(&self)->u64{self.provider.bytes()}
    pub fn executable_sha256(&self)->&[u8;32]{self.provider.sha256()}
    pub fn info(&self)->&CapturedReviewPart{&self.expected.native.info}
    pub fn pins(&self)->&CapturedReviewPart{&self.expected.native.pins}
    pub fn provisioning_profile(&self)->&CapturedReviewPart{&self.expected.native.profile}
    pub fn resource_seal(&self)->&CapturedReviewPart{&self.expected.native.seal}
    pub fn locales(&self)->&[CapturedReviewPart;4]{&self.expected.native.locales}
}
pub(super) fn admit_provider(expected:&ExpectedProviderBundle,facts:NativeObservation)->Result<SignedProviderBundleObservation,Error>{
    Ok(SignedProviderBundleObservation{expected:expected.clone(),provider:admit(&expected.provider,facts)?})
}

/// Requires a private, read-only APFS standalone bundle capture and independent
/// expected hashes; never inspect the active system-extension copy in place.
pub fn inspect_provider_bundle(expected:&ExpectedProviderBundle,path:&Path)->Result<SignedProviderBundleObservation,Error>{
    if path.file_name()!=Some(std::ffi::OsStr::new(expected.name())){return Err(Error::Expected);}
    let path=checked_path(path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_provider_bundle(path:*const std::ffi::c_char,expected:*const NativeProviderExpected,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();
        native_result(unsafe{mlv_identity_inspect_provider_bundle(path.as_ptr(),&expected.native,&mut facts)})?;
        admit_provider(expected,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(expected,path);Err(Error::Unavailable)}
}

#[cfg(test)]
mod tests;

/// Prepared pre-sign payload. Genuine Agent pins and the opaque Apple profile
/// must already be present; this type does not authorize either input.
#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedUnsignedProviderBundle{info:CapturedReviewPart,executable:CapturedReviewPart,pins:CapturedReviewPart,locales:[CapturedReviewPart;4],profile:CapturedReviewPart}
impl ExpectedUnsignedProviderBundle{
    pub fn new(executable:CapturedReviewPart,info:CapturedReviewPart,pins:CapturedReviewPart,profile:CapturedReviewPart,locales:[CapturedReviewPart;4])->Result<Self,Error>{
        if executable.bytes()<64||info.bytes()>65536||pins.bytes()>8192||profile.bytes()>1048576||locales.iter().any(|p|p.bytes()>4096){return Err(Error::Expected);}
        let total=executable.bytes()+info.bytes()+pins.bytes()+profile.bytes()+locales.iter().map(|p|p.bytes()).sum::<u64>();
        if total>LIMIT{return Err(Error::Expected);}Ok(Self{info,executable,pins,locales,profile})
    }
    pub fn executable(&self)->&CapturedReviewPart{&self.executable}
    pub fn info(&self)->&CapturedReviewPart{&self.info}
    pub fn pins(&self)->&CapturedReviewPart{&self.pins}
    pub fn provisioning_profile(&self)->&CapturedReviewPart{&self.profile}
    pub fn locales(&self)->&[CapturedReviewPart;4]{&self.locales}
    pub(super) fn compatible(&self,expected:&ExpectedProviderBundle)->bool{
        expected.native.provider.count==1&&self.executable.bytes()<expected.native.provider.bytes
            &&self.info==expected.native.info&&self.pins==expected.native.pins&&self.profile==expected.native.profile&&self.locales==expected.native.locales
    }
}

#[derive(Debug)]
pub struct SignedProviderBundleBuildObservation{signed:SignedProviderBundleObservation,unsigned:ExpectedUnsignedProviderBundle}
impl SignedProviderBundleBuildObservation{
    pub(super) fn runtime_context(&self)->&NativeExpected{self.signed.expected.identity_expected()}
    pub(super) fn runtime_agent_pins(&self)->Result<Vec<String>,Error>{
        serde_json::from_slice::<Pins>(self.signed.expected.agent_pins_bytes()).map(|value|value.agent.cdhashes).map_err(|_|Error::Expected)
    }
    pub fn signed(&self)->&SignedProviderBundleObservation{&self.signed}
    pub fn unsigned(&self)->&ExpectedUnsignedProviderBundle{&self.unsigned}
    pub fn matches(&self,expected:&ExpectedProviderBundle,unsigned:&ExpectedUnsignedProviderBundle)->bool{self.signed.matches(expected)&&self.unsigned==*unsigned}
    pub(super) fn matches_nested(&self,signed:&SignedProviderBundleObservation,unsigned:&ExpectedUnsignedProviderBundle)->bool{
        self.signed.expected==signed.expected&&self.unsigned==*unsigned
            &&self.signed.executable_bytes()==signed.executable_bytes()&&self.signed.executable_sha256()==signed.executable_sha256()
            &&self.signed.architectures().len()==signed.architectures().len()
            &&self.signed.architectures().iter().zip(signed.architectures()).all(|(a,b)|a.architecture()==b.architecture()
                &&a.digest_algorithm()==b.digest_algorithm()&&a.signing_flags()==b.signing_flags()&&a.cdhash()==b.cdhash())
    }
}
fn admit_provider_build(expected:&ExpectedProviderBundle,unsigned:&ExpectedUnsignedProviderBundle,facts:NativeObservation)->Result<SignedProviderBundleBuildObservation,Error>{
    if !unsigned.compatible(expected){return Err(Error::Expected);}
    Ok(SignedProviderBundleBuildObservation{signed:admit_provider(expected,facts)?,unsigned:unsigned.clone()})
}

#[cfg(test)]
pub(super) fn runtime_fixture(expected:&ExpectedProviderBundle,unsigned:&ExpectedUnsignedProviderBundle,hash:u8)->SignedProviderBundleBuildObservation{
    let mut facts=super::tests::facts(&expected.provider);facts.slices[0].cdhash=[hash;20];facts.slices[0].flags=0x12000;admit_provider_build(expected,unsigned,facts).unwrap()
}
#[cfg(test)]
pub(super) fn set_runtime_fixture_flags(value:&mut SignedProviderBundleBuildObservation,flags:u32){for architecture in &mut value.signed.provider.architectures{architecture.flags=flags;}}
#[cfg(test)]
pub(super) fn runtime_fixture_expected(value:&SignedProviderBundleBuildObservation)->ExpectedProviderBundle{value.signed.expected.clone()}
#[cfg(test)]
pub(super) fn runtime_fixture_changed(value:&SignedProviderBundleBuildObservation,which:usize)->SignedProviderBundleBuildObservation{
    let mut e=value.signed.expected.clone();let mut u=value.unsigned.clone();
    let changed=|p:&CapturedReviewPart|CapturedReviewPart::new(p.bytes(),&hex(&[99;32])).unwrap();
    match which{
        0=>e.native.provider.bytes+=1,1=>e.native.provider.sha256=[99;32],
        2=>{e.native.info=changed(&e.native.info);u.info=e.native.info.clone();},
        3=>{e.native.pins=changed(&e.native.pins);u.pins=e.native.pins.clone();},
        4=>{e.native.profile=changed(&e.native.profile);u.profile=e.native.profile.clone();},
        5=>e.native.seal=changed(&e.native.seal),
        6..=9=>{let i=which-6;e.native.locales[i]=changed(&e.native.locales[i]);u.locales[i]=e.native.locales[i].clone();},
        10=>u.executable=CapturedReviewPart::new(u.executable.bytes()+1,&hex(u.executable.sha256())).unwrap(),
        11=>u.executable=changed(&u.executable),_=>{}
    }
    e.provider.native=e.native.provider.clone();let mut out=runtime_fixture(&e,&u,value.signed.architectures()[0].cdhash()[0]);
    match which{12=>out.signed.provider.architectures[0].algorithm=4,13=>out.signed.provider.architectures[0].flags|=0x100,14=>out.signed.provider.architectures[0].cdhash=[28;20],_=>{}}
    out
}

/// Retain both immutable captures, permit only bounded thin Mach-O signing
/// allocation and an added resource seal, then inspect the signed Provider.
/// This does not observe a compiler, signer job or Apple profile authorization.
pub fn inspect_provider_bundle_build(expected:&ExpectedProviderBundle,unsigned:&ExpectedUnsignedProviderBundle,input_path:&Path,signed_path:&Path)->Result<SignedProviderBundleBuildObservation,Error>{
    if !unsigned.compatible(expected)||input_path==signed_path{return Err(Error::Expected);}
    for path in [input_path,signed_path]{if path.file_name()!=Some(std::ffi::OsStr::new(expected.name())){return Err(Error::Expected);}}
    let input=checked_path(input_path)?;let signed=checked_path(signed_path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_provider_build(input:*const std::ffi::c_char,signed:*const std::ffi::c_char,expected:*const NativeProviderExpected,unsigned:*const ExpectedUnsignedProviderBundle,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();
        native_result(unsafe{mlv_identity_inspect_provider_build(input.as_ptr(),signed.as_ptr(),&expected.native,unsigned,&mut facts)})?;
        admit_provider_build(expected,unsigned,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(input,signed);Err(Error::Unavailable)}
}
