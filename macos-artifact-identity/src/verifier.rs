//! Separate typed factory observations for the least-privileged code verifier.
//! No Agent observation escapes this interface, and no observation authorizes
//! a signing job, mutable path, installation or a running process.
use super::*;

const BINARY:&str="milvago-code-verifier";
const PROFILE:u32=2;
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedVerifier{inner:ExpectedAgent}
impl ExpectedVerifier{
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architectures:&[Architecture],bytes:u64,sha256:&str)->Result<Self,Error>{
        let mut inner=ExpectedAgent::new(edition,team,release,source,BINARY,false,architectures,bytes,sha256)?;
        inner.native.profile=PROFILE;
        Ok(Self{inner})
    }
}
#[derive(Debug)]
pub struct SignedVerifierObservation{inner:SignedAgentObservation}
impl SignedVerifierObservation{
    pub fn bytes(&self)->u64{self.inner.bytes()}
    pub fn sha256(&self)->&[u8;32]{self.inner.sha256()}
    pub fn architectures(&self)->&[ArchitectureHash]{self.inner.architectures()}
    pub fn matches(&self,expected:&ExpectedVerifier)->bool{self.inner.matches(&expected.inner)}
}
pub fn inspect_verifier(expected:&ExpectedVerifier,path:&Path)->Result<SignedVerifierObservation,Error>{
    inspect(&expected.inner,path).map(|inner|SignedVerifierObservation{inner})
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedUnsignedVerifier{inner:ExpectedUnsignedAgent}
impl ExpectedUnsignedVerifier{
    pub fn new(bytes:u64,sha256:&str)->Result<Self,Error>{ExpectedUnsignedAgent::new(bytes,sha256).map(|inner|Self{inner})}
    pub fn bytes(&self)->u64{self.inner.bytes()}
    pub fn sha256(&self)->&[u8;32]{self.inner.sha256()}
}
#[derive(Debug)]
pub struct SignedVerifierBuildObservation{inner:SignedAgentBuildObservation,unsigned:ExpectedUnsignedVerifier}
impl SignedVerifierBuildObservation{
    pub(super) fn runtime_context(&self)->&NativeExpected{&self.inner.signed().expected.native}
    pub fn bytes(&self)->u64{self.inner.signed().bytes()}
    pub fn sha256(&self)->&[u8;32]{self.inner.signed().sha256()}
    pub fn architectures(&self)->&[ArchitectureHash]{self.inner.signed().architectures()}
    pub fn unsigned(&self)->&ExpectedUnsignedVerifier{&self.unsigned}
    pub fn matches(&self,expected:&ExpectedVerifier,unsigned:&ExpectedUnsignedVerifier)->bool{
        self.inner.matches(&expected.inner,&unsigned.inner)&&self.unsigned==*unsigned
    }
}
pub fn inspect_verifier_build(expected:&ExpectedVerifier,unsigned:&ExpectedUnsignedVerifier,unsigned_path:&Path,signed_path:&Path)->Result<SignedVerifierBuildObservation,Error>{
    inspect_build(&expected.inner,&unsigned.inner,unsigned_path,signed_path).map(|inner|SignedVerifierBuildObservation{inner,unsigned:unsigned.clone()})
}

#[cfg(test)]
pub(super) fn runtime_fixture(expected:&ExpectedVerifier,unsigned:&ExpectedUnsignedVerifier,hash:u8)->SignedVerifierBuildObservation{
    SignedVerifierBuildObservation{inner:correspondence::runtime_fixture(&expected.inner,&unsigned.inner,hash),unsigned:unsigned.clone()}
}
#[cfg(test)]
pub(super) fn set_runtime_fixture_flags(value:&mut SignedVerifierBuildObservation,flags:u32){correspondence::set_runtime_fixture_flags(&mut value.inner,flags);}

#[cfg(test)]
mod tests{
    use super::*;
    fn expected()->ExpectedVerifier{ExpectedVerifier::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],4096,&"22".repeat(32)).unwrap()}
    #[test]fn verifier_profile_is_distinct_from_both_agent_profiles_and_binds_its_binary(){
        let expected=expected();assert_eq!(expected.inner.native.profile,PROFILE);
        assert_eq!(&expected.inner.native.binary[..BINARY.len()],BINARY.as_bytes());
        for proxy in [false,true]{
            let agent=ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),BINARY,proxy,&[Architecture::Arm64],4096,&"22".repeat(32)).unwrap();
            assert_ne!(agent,expected.inner);
        }
    }
    #[test]fn verifier_observation_keeps_capture_and_role_context_together(){
        let expected=expected();let facts=super::super::tests::facts(&expected.inner);
        let observed=SignedVerifierObservation{inner:admit(&expected.inner,facts).unwrap()};
        assert!(observed.matches(&expected));assert_eq!(observed.bytes(),4096);assert_eq!(observed.architectures().len(),1);
        for (team,release,source,hash) in [("BBBBBBBBBB","9.99.1","11".repeat(32),"22".repeat(32)),("AAAAAAAAAA","9.99.2","11".repeat(32),"22".repeat(32)),("AAAAAAAAAA","9.99.1","33".repeat(32),"22".repeat(32)),("AAAAAAAAAA","9.99.1","11".repeat(32),"44".repeat(32))]{
            let other=ExpectedVerifier::new(Edition::Community,team,release,&source,&[Architecture::Arm64],4096,&hash).unwrap();assert!(!observed.matches(&other));
        }
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn verifier_has_no_portable_signature_or_build_correspondence_fallback(){
        let expected=expected();assert_eq!(inspect_verifier(&expected,Path::new("/fixture/milvago-code-verifier")).err(),Some(Error::Unavailable));
        let unsigned=ExpectedUnsignedVerifier::new(2048,&"33".repeat(32)).unwrap();
        assert_eq!(inspect_verifier_build(&expected,&unsigned,Path::new("/before/milvago-code-verifier"),Path::new("/after/milvago-code-verifier")).err(),Some(Error::Unavailable));
    }
    #[test]fn verifier_inputs_reject_invalid_captures_and_noncanonical_identity(){
        for release in ["9.99","9.99.01","9.99.1-extra"]{assert!(ExpectedVerifier::new(Edition::Community,"AAAAAAAAAA",release,&"11".repeat(32),&[Architecture::Arm64],4096,&"22".repeat(32)).is_err());}
        assert!(ExpectedUnsignedVerifier::new(0,&"11".repeat(32)).is_err());
        assert!(ExpectedUnsignedVerifier::new(2048,&"00".repeat(32)).is_err());
        let expected=expected();assert_eq!(inspect_verifier(&expected,Path::new("../milvago-code-verifier")).err(),Some(Error::Expected));
    }
}
