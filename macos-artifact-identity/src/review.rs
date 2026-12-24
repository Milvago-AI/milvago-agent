//! A closed Review bundle is observed as one immutable tree. Neither executable
//! may be promoted to Agent authority or reopened later using this observation.
use super::*;

const INFO_LIMIT:u64=64*1024;
const SEAL_LIMIT:u64=2*1024*1024;

#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct CapturedReviewPart{bytes:u64,sha256:[u8;32]}
impl CapturedReviewPart{
    pub fn new(bytes:u64,sha256:&str)->Result<Self,Error>{
        if !(1..=LIMIT).contains(&bytes){return Err(Error::Expected);}
        Ok(Self{bytes,sha256:hex32(sha256)?})
    }
    pub fn bytes(&self)->u64{self.bytes}
    pub fn sha256(&self)->&[u8;32]{&self.sha256}
}

#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
struct NativeReviewExpected{review:NativeExpected,verifier:NativeExpected,info:CapturedReviewPart,seal:CapturedReviewPart}

/// All four identities must come from the coordinator's independent post-sign
/// capture of the same bundle, not from a report contained in that bundle.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedReviewBundle{native:NativeReviewExpected,review:ExpectedAgent,verifier:ExpectedAgent}
impl ExpectedReviewBundle{
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architectures:&[Architecture],review:CapturedReviewPart,verifier:CapturedReviewPart,info:CapturedReviewPart,seal:CapturedReviewPart)->Result<Self,Error>{
        if info.bytes>INFO_LIMIT||seal.bytes>SEAL_LIMIT{return Err(Error::Expected);}
        let mut review=ExpectedAgent::new(edition,team,release,source,"milvago-macos-review",false,architectures,review.bytes,&hex(&review.sha256))?;
        let mut verifier=ExpectedAgent::new(edition,team,release,source,"milvago-code-verifier",false,architectures,verifier.bytes,&hex(&verifier.sha256))?;
        review.native.profile=3;verifier.native.profile=2;
        let native=NativeReviewExpected{review:review.native.clone(),verifier:verifier.native.clone(),info,seal};
        Ok(Self{native,review,verifier})
    }
}

#[derive(Debug)]
pub struct SignedReviewBundleObservation{expected:ExpectedReviewBundle,review:SignedAgentObservation,verifier:SignedAgentObservation}
impl SignedReviewBundleObservation{
    pub fn matches(&self,expected:&ExpectedReviewBundle)->bool{
        self.expected==*expected&&self.review.matches(&expected.review)&&self.verifier.matches(&expected.verifier)
    }
    pub fn review_architectures(&self)->&[ArchitectureHash]{self.review.architectures()}
    pub fn verifier_architectures(&self)->&[ArchitectureHash]{self.verifier.architectures()}
    pub fn review_bytes(&self)->u64{self.review.bytes()}
    pub fn review_sha256(&self)->&[u8;32]{self.review.sha256()}
    pub fn verifier_bytes(&self)->u64{self.verifier.bytes()}
    pub fn verifier_sha256(&self)->&[u8;32]{self.verifier.sha256()}
    pub fn info(&self)->&CapturedReviewPart{&self.expected.native.info}
    pub fn resource_seal(&self)->&CapturedReviewPart{&self.expected.native.seal}
}

fn admit_bundle(expected:&ExpectedReviewBundle,facts:[NativeObservation;2])->Result<SignedReviewBundleObservation,Error>{
    let [review,verifier]=facts;
    Ok(SignedReviewBundleObservation{expected:expected.clone(),review:admit(&expected.review,review)?,verifier:admit(&expected.verifier,verifier)?})
}

/// Native inspection of exactly Info.plist, two executables and CodeResources.
/// The enclosing sandbox and genuinely read-only APFS capture are mandatory.
pub fn inspect_review_bundle(expected:&ExpectedReviewBundle,path:&Path)->Result<SignedReviewBundleObservation,Error>{
    let text=path.to_str().ok_or(Error::Expected)?;
    if path.file_name()!=Some(std::ffi::OsStr::new("Milvago Review.app")){return Err(Error::Expected);}
    let path=checked_path(Path::new(text))?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_review_bundle(path:*const std::ffi::c_char,expected:*const NativeReviewExpected,output:*mut NativeObservation)->i32;}
        let mut facts=[NativeObservation::default(),NativeObservation::default()];
        native_result(unsafe{mlv_identity_inspect_review_bundle(path.as_ptr(),&expected.native,facts.as_mut_ptr())})?;
        admit_bundle(expected,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=(expected,path);Err(Error::Unavailable)}
}

#[repr(C)]
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedUnsignedReviewBundle{info:CapturedReviewPart,review:CapturedReviewPart,verifier:CapturedReviewPart}
impl ExpectedUnsignedReviewBundle{
    pub fn new(review:CapturedReviewPart,verifier:CapturedReviewPart,info:CapturedReviewPart)->Result<Self,Error>{
        if review.bytes<64||verifier.bytes<64||info.bytes>INFO_LIMIT{return Err(Error::Expected);}
        Ok(Self{info,review,verifier})
    }
    pub fn review(&self)->&CapturedReviewPart{&self.review}
    pub fn verifier(&self)->&CapturedReviewPart{&self.verifier}
    pub fn info(&self)->&CapturedReviewPart{&self.info}
}

#[derive(Debug)]
pub struct SignedReviewBundleBuildObservation{signed:SignedReviewBundleObservation,unsigned:ExpectedUnsignedReviewBundle}
impl SignedReviewBundleBuildObservation{
    pub(super) fn runtime_context(&self)->&NativeExpected{&self.signed.expected.native.review}
    pub(super) fn verifier_context(&self)->&NativeExpected{&self.signed.expected.native.verifier}
    pub fn signed(&self)->&SignedReviewBundleObservation{&self.signed}
    pub fn unsigned(&self)->&ExpectedUnsignedReviewBundle{&self.unsigned}
    pub fn matches(&self,expected:&ExpectedReviewBundle,unsigned:&ExpectedUnsignedReviewBundle)->bool{
        self.signed.matches(expected)&&self.unsigned==*unsigned
    }
}

/// Compare both thin executable captures and unchanged Info bytes, then perform
/// the complete native signed-bundle inspection while keeping both trees open.
/// This does not attest the compiler or the operator of a signing job.
pub fn inspect_review_bundle_build(expected:&ExpectedReviewBundle,unsigned:&ExpectedUnsignedReviewBundle,input_path:&Path,signed_path:&Path)->Result<SignedReviewBundleBuildObservation,Error>{
    if expected.native.review.count!=1||unsigned.info!=expected.native.info
        ||unsigned.review.bytes>=expected.native.review.bytes||unsigned.verifier.bytes>=expected.native.verifier.bytes
        ||input_path==signed_path{return Err(Error::Expected);}
    for path in [input_path,signed_path]{if path.file_name()!=Some(std::ffi::OsStr::new("Milvago Review.app")){return Err(Error::Expected);}}
    let input=checked_path(input_path)?;let signed=checked_path(signed_path)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_review_build(input:*const std::ffi::c_char,signed:*const std::ffi::c_char,expected:*const NativeReviewExpected,unsigned:*const ExpectedUnsignedReviewBundle,output:*mut NativeObservation)->i32;}
        let mut facts=[NativeObservation::default(),NativeObservation::default()];
        native_result(unsafe{mlv_identity_inspect_review_build(input.as_ptr(),signed.as_ptr(),&expected.native,unsigned,facts.as_mut_ptr())})?;
        Ok(SignedReviewBundleBuildObservation{signed:admit_bundle(expected,facts)?,unsigned:unsigned.clone()})
    }
    #[cfg(not(target_os="macos"))]{let _=(input,signed);Err(Error::Unavailable)}
}

#[cfg(test)]
pub(super) fn runtime_fixture(expected:&ExpectedReviewBundle,unsigned:&ExpectedUnsignedReviewBundle,review_hash:u8,verifier_hash:u8,algorithm:u32)->SignedReviewBundleBuildObservation{
    let mut review=super::tests::facts(&expected.review);review.slices[0].cdhash=[review_hash;20];review.slices[0].flags=0x12000;
    let mut verifier=super::tests::facts(&expected.verifier);verifier.slices[0].cdhash=[verifier_hash;20];verifier.slices[0].algorithm=algorithm;verifier.slices[0].flags=0x12000;
    SignedReviewBundleBuildObservation{signed:admit_bundle(expected,[review,verifier]).unwrap(),unsigned:unsigned.clone()}
}
#[cfg(test)]
pub(super) fn set_runtime_fixture_flags(value:&mut SignedReviewBundleBuildObservation,nested:bool,flags:u32){let signed=if nested{&mut value.signed.verifier}else{&mut value.signed.review};for architecture in &mut signed.architectures{architecture.flags=flags;}}

#[cfg(test)]
mod tests{
    use super::*;
    fn part(bytes:u64,n:u8)->CapturedReviewPart{CapturedReviewPart::new(bytes,&hex(&[n;32])).unwrap()}
    fn expected()->ExpectedReviewBundle{ExpectedReviewBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],part(4096,2),part(4096,3),part(2048,4),part(2048,5)).unwrap()}
    #[test]fn review_bundle_binds_all_parts_and_keeps_executable_roles_distinct(){
        let e=expected();assert_eq!(e.native.review.profile,3);assert_eq!(e.native.verifier.profile,2);
        let observed=admit_bundle(&e,[super::super::tests::facts(&e.review),super::super::tests::facts(&e.verifier)]).unwrap();
        assert!(observed.matches(&e));assert_eq!(observed.review_architectures().len(),1);assert_eq!(observed.verifier_architectures().len(),1);
        for which in 0..4{let mut other=e.clone();match which{0=>other.native.review.sha256[0]^=1,1=>other.native.verifier.sha256[0]^=1,2=>other.native.info.sha256[0]^=1,_=>other.native.seal.sha256[0]^=1};assert!(!observed.matches(&other));}
        assert!(admit_bundle(&e,[super::super::tests::facts(&e.verifier),super::super::tests::facts(&e.review)]).is_err());
    }
    #[test]fn review_bundle_rejects_unbounded_parts_and_mismatched_identity(){
        for size in [0,LIMIT+1,u64::MAX]{assert!(CapturedReviewPart::new(size,&"11".repeat(32)).is_err());}
        for (info,seal)in[(INFO_LIMIT+1,1),(1,SEAL_LIMIT+1)]{assert!(ExpectedReviewBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],part(4096,2),part(4096,3),part(info,4),part(seal,5)).is_err());}
        let e=expected();let mut facts=super::super::tests::facts(&e.verifier);facts.slices[0].flags=2;
        assert_eq!(admit_bundle(&e,[super::super::tests::facts(&e.review),facts]).err(),Some(Error::Signature));
    }
    #[test]fn review_bundle_native_abi_has_no_hidden_layout_assumption(){
        unsafe extern "C"{fn mlv_review_expected_size()->usize;}
        assert_eq!(unsafe{mlv_review_expected_size()},size_of::<NativeReviewExpected>());
    }
    #[test]fn review_bundle_build_capture_abi_and_result_bind_all_three_input_files(){
        unsafe extern "C"{fn mlv_review_unsigned_size()->usize;}
        assert_eq!(unsafe{mlv_review_unsigned_size()},size_of::<ExpectedUnsignedReviewBundle>());
        let e=expected();let input=ExpectedUnsignedReviewBundle::new(part(2048,6),part(2048,7),part(2048,4)).unwrap();
        let signed=admit_bundle(&e,[super::super::tests::facts(&e.review),super::super::tests::facts(&e.verifier)]).unwrap();
        let result=SignedReviewBundleBuildObservation{signed,unsigned:input.clone()};assert!(result.matches(&e,&input));
        for index in 0..3{let mut changed=input.clone();match index{0=>changed.info.sha256[0]^=1,1=>changed.review.sha256[0]^=1,_=>changed.verifier.sha256[0]^=1};assert!(!result.matches(&e,&changed));}
    }
    #[test]fn review_bundle_build_refuses_wrong_info_fat_profiles_and_identical_paths(){
        let e=expected();let path=Path::new("/one/Milvago Review.app");let other=Path::new("/two/Milvago Review.app");
        for (review,verifier,info)in[(63,2048,2048),(2048,63,2048),(2048,2048,INFO_LIMIT+1)]{assert!(ExpectedUnsignedReviewBundle::new(part(review,6),part(verifier,7),part(info,4)).is_err());}
        let mut input=ExpectedUnsignedReviewBundle::new(part(2048,6),part(2048,7),part(2048,4)).unwrap();
        assert_eq!(inspect_review_bundle_build(&e,&input,path,path).err(),Some(Error::Expected));
        input.info.sha256[0]^=1;assert_eq!(inspect_review_bundle_build(&e,&input,path,other).err(),Some(Error::Expected));
        input.info.sha256[0]^=1;let mut fat=e.clone();fat.native.review.count=2;
        assert_eq!(inspect_review_bundle_build(&fat,&input,path,other).err(),Some(Error::Expected));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn review_bundle_build_has_no_portable_cryptographic_fallback(){
        let input=ExpectedUnsignedReviewBundle::new(part(2048,6),part(2048,7),part(2048,4)).unwrap();
        assert_eq!(inspect_review_bundle_build(&expected(),&input,Path::new("/before/Milvago Review.app"),Path::new("/after/Milvago Review.app")).err(),Some(Error::Unavailable));
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn review_bundle_has_no_portable_signature_fallback(){
        let e=expected();assert_eq!(inspect_review_bundle(&e,Path::new("/fixture/Milvago Review.app")).err(),Some(Error::Unavailable));
        for path in ["/fixture/Other.app","relative/Milvago Review.app","/fixture/../Milvago Review.app"]{assert_eq!(inspect_review_bundle(&e,Path::new(path)).err(),Some(Error::Expected));}
    }
}
