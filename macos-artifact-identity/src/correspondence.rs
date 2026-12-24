use super::*;

/// Expected identity of an independently captured unsigned Agent build output.
/// This is coordinator input, not a worker-supplied claim of build provenance.
#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedUnsignedAgent{bytes:u64,sha256:[u8;32]}
impl ExpectedUnsignedAgent{
    pub fn new(bytes:u64,sha256:&str)->Result<Self,Error>{
        if !(64..=LIMIT).contains(&bytes){return Err(Error::Expected);}
        Ok(Self{bytes,sha256:hex32(sha256)?})
    }
    pub fn bytes(&self)->u64{self.bytes}
    pub fn sha256(&self)->&[u8;32]{&self.sha256}
}

/// Native signed identity plus exact thin-executable signing-allocation delta.
/// Neither this result nor the embedded source reference observes a signer job
/// or attests that a particular compiler produced the unsigned capture.
#[derive(Debug)]
pub struct SignedAgentBuildObservation{signed:SignedAgentObservation,unsigned:ExpectedUnsignedAgent}
impl SignedAgentBuildObservation{
    pub fn signed(&self)->&SignedAgentObservation{&self.signed}
    pub fn unsigned(&self)->&ExpectedUnsignedAgent{&self.unsigned}
    pub fn matches(&self,signed:&ExpectedAgent,unsigned:&ExpectedUnsignedAgent)->bool{self.signed.matches(signed)&&self.unsigned==*unsigned}
}

/// Inspect two independent immutable captures in the native macOS sandbox.
/// Only one-architecture thin Agent files are supported. Both paths must meet
/// the same read-only private APFS policy as `inspect`, with the same leaf name.
pub fn inspect_build(expected:&ExpectedAgent,unsigned:&ExpectedUnsignedAgent,unsigned_path:&Path,signed_path:&Path)->Result<SignedAgentBuildObservation,Error>{
    if expected.architectures.len()!=1||expected.native.bytes<=unsigned.bytes{return Err(Error::Expected);}
    let unsigned_path=checked_path(unsigned_path)?;let signed_path=checked_path(signed_path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_build(input_path:*const std::ffi::c_char,signed_path:*const std::ffi::c_char,expected:*const NativeExpected,input:*const ExpectedUnsignedAgent,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();
        native_result(unsafe{mlv_identity_inspect_build(unsigned_path.as_ptr(),signed_path.as_ptr(),&expected.native,unsigned,&mut facts)})?;
        Ok(SignedAgentBuildObservation{signed:admit(expected,facts)?,unsigned:unsigned.clone()})
    }
    #[cfg(not(target_os="macos"))]{let _=(unsigned_path,signed_path);Err(Error::Unavailable)}
}

#[cfg(test)]
pub(crate) mod tests;

// Synthetic admission for cross-role policy tests only, never native evidence.
#[cfg(test)]
pub(super) fn runtime_fixture(expected:&ExpectedAgent,unsigned:&ExpectedUnsignedAgent,hash:u8)->SignedAgentBuildObservation{
    let mut facts=super::tests::facts(expected);facts.slices[0].cdhash=[hash;20];facts.slices[0].flags=0x12000;
    SignedAgentBuildObservation{signed:admit(expected,facts).unwrap(),unsigned:unsigned.clone()}
}
#[cfg(test)]
pub(super) fn set_runtime_fixture_flags(value:&mut SignedAgentBuildObservation,flags:u32){for architecture in &mut value.signed.architectures{architecture.flags=flags;}}
