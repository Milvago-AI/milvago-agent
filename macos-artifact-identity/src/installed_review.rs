//! Retained Root installation observation, distinct from immutable factory
//! capture, signing custody and running-process or approval authority.
use super::*;

#[repr(C)]
#[derive(Clone,Debug,PartialEq,Eq)]
struct NativeInstalledReview{review:NativeExpected,verifier:NativeExpected}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ExpectedInstalledReview{native:NativeInstalledReview,architectures:Vec<Architecture>,pins:[Vec<[u8;20]>;2]}
impl ExpectedInstalledReview{
    /// Both executable identities and pins come from the retained verified
    /// release. Resource measurements never become trusted expected captures.
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architectures:&[Architecture],review:CapturedReviewPart,verifier:CapturedReviewPart,review_pins:&[[u8;20]],verifier_pins:&[[u8;20]])->Result<Self,Error>{
        let mut r=ExpectedAgent::new(edition,team,release,source,"milvago-macos-review",false,architectures,review.bytes(),&hex(review.sha256()))?;
        let mut v=ExpectedAgent::new(edition,team,release,source,"milvago-code-verifier",false,architectures,verifier.bytes(),&hex(verifier.sha256()))?;
        r.native.profile=3;v.native.profile=2;
        let mut pins=[review_pins.to_vec(),verifier_pins.to_vec()];
        for values in &mut pins{values.sort();if values.len()!=r.architectures.len()||values.contains(&[0;20])||values.windows(2).any(|p|p[0]==p[1]){return Err(Error::Expected);}}
        Ok(Self{native:NativeInstalledReview{review:r.native,verifier:v.native},architectures:r.architectures,pins})
    }
    pub fn path(&self)->std::path::PathBuf{Path::new("/Library/Application Support/Milvago").join(if self.native.review.edition==0{"community"}else{"commercial"}).join("Milvago Review.app")}
    pub fn source_path(&self)->std::path::PathBuf{Path::new("/Library/Application Support/Milvago").join(if self.native.review.edition==0{"community"}else{"commercial"}).join("installation/review-source/Milvago Review.app")}
    pub fn release_path(&self,location:&ReleaseLocation)->Result<std::path::PathBuf,Error>{location.artifact_path(self.native.review.edition,2)}
    pub fn executable_sizes(&self)->[u64;2]{[self.native.review.bytes,self.native.verifier.bytes]}
    pub fn executable_sha256(&self)->[[u8;32];2]{[self.native.review.sha256,self.native.verifier.sha256]}
}
fn admit(expected:&ExpectedInstalledReview,facts:[NativeObservation;2])->Result<(),Error>{
    for (index,(e,f)) in [&expected.native.review,&expected.native.verifier].into_iter().zip(facts).enumerate(){
        if f.bytes!=e.bytes||f.sha256!=e.sha256||f.count!=e.count{return Err(Error::Snapshot);}
        let mut pins=Vec::new();
        for (i,arch) in expected.architectures.iter().enumerate(){let slice=f.slices[i];
            if slice.cpu!=arch.cpu(){return Err(Error::Architecture);}
            if !matches!(slice.algorithm,2|4)||slice.flags&0x12000!=0x12000||slice.flags&2!=0||slice.cdhash==[0;20]{return Err(Error::Signature);}
            pins.push(slice.cdhash);
        }
        pins.sort();if pins!=expected.pins[index]{return Err(Error::Signature);}
    }Ok(())
}

/// Owns the native path/tree descriptors. The installer must call check after
/// observations, revalidate before acknowledgement and close explicitly. This
/// does not authorize executing the helper or approving a request.
pub struct InstalledReviewObservation{
    expected:ExpectedInstalledReview,
    #[cfg(target_os="macos")]handle:Option<std::ptr::NonNull<std::ffi::c_void>>,
}
#[cfg(target_os="macos")]
unsafe extern "C"{
    fn mlv_identity_installed_review_open(expected:*const NativeInstalledReview,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation)->i32;
    fn mlv_identity_installed_review_check(handle:*mut std::ffi::c_void)->i32;
    fn mlv_identity_installed_review_revalidate(handle:*mut std::ffi::c_void,output:*mut NativeObservation)->i32;
    fn mlv_identity_installed_review_close(handle:*mut std::ffi::c_void)->i32;
}
impl InstalledReviewObservation{
    pub fn matches(&self,expected:&ExpectedInstalledReview)->bool{self.expected==*expected}
    pub fn check(&self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_installed_review_check(self.handle.ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    pub fn revalidate(&mut self)->Result<(),Error>{
        #[cfg(target_os="macos")]{let mut facts=[NativeObservation::default(),NativeObservation::default()];native_result(unsafe{mlv_identity_installed_review_revalidate(self.handle.ok_or(Error::Snapshot)?.as_ptr(),facts.as_mut_ptr())})?;admit(&self.expected,facts)}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    pub fn close(mut self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_installed_review_close(self.handle.take().ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{let _=&mut self;Err(Error::Unavailable)}
    }
}
impl Drop for InstalledReviewObservation{fn drop(&mut self){
    #[cfg(target_os="macos")]if let Some(handle)=self.handle.take(){unsafe{mlv_identity_installed_review_close(handle.as_ptr());}}
}}
/// Root only, fixed edition path, no caller-selected file or native-success
/// flag. Supervise blocking filesystem/Security work and serialize installation.
pub fn inspect_installed_review(expected:&ExpectedInstalledReview)->Result<InstalledReviewObservation,Error>{
    #[cfg(target_os="macos")]{
        let mut handle=std::ptr::null_mut();let mut facts=[NativeObservation::default(),NativeObservation::default()];
        native_result(unsafe{mlv_identity_installed_review_open(&expected.native,&mut handle,facts.as_mut_ptr())})?;
        let observation=InstalledReviewObservation{expected:expected.clone(),handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit(expected,facts){let _=observation.close();return Err(error);}Ok(observation)
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(u32)]
pub enum ReviewFile{Info=0,Review=1,Verifier=2,Resources=3,Ticket=4}
impl ReviewFile{pub const ALL:[Self;5]=[Self::Info,Self::Review,Self::Verifier,Self::Resources,Self::Ticket];}
/// A measurement of one retained, natively authenticated incoming tree. It is
/// not an independent factory capture or authority detached from that tree.
#[repr(C)]
#[derive(Default)]
pub struct ReviewSourcePart{bytes:u64,sha256:[u8;32]}
impl ReviewSourcePart{pub fn bytes(&self)->u64{self.bytes}pub fn sha256(&self)->&[u8;32]{&self.sha256}}
fn source_parts(expected:&ExpectedInstalledReview,parts:&[ReviewSourcePart;5])->Result<(),Error>{
    for(index,part)in parts.iter().enumerate(){let limit=if index==0{65536}else if index>=3{2*1024*1024}else{LIMIT};
        if part.bytes<(if index==1||index==2{33}else{1})||part.bytes>limit||part.sha256==[0;32]{return Err(Error::Snapshot);}}
    for(index,value)in [1,2].into_iter().zip([&expected.native.review,&expected.native.verifier]){if parts[index].bytes!=value.bytes||parts[index].sha256!=value.sha256{return Err(Error::Snapshot);}}Ok(())
}
pub struct ReviewSourceObservation{
    expected:ExpectedInstalledReview,parts:[ReviewSourcePart;5],
    #[cfg(target_os="macos")]handle:Option<std::ptr::NonNull<std::ffi::c_void>>,
}
#[cfg(target_os="macos")]
unsafe extern "C"{
    fn mlv_identity_review_source_open(expected:*const NativeInstalledReview,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation,parts:*mut ReviewSourcePart)->i32;
    fn mlv_identity_review_source_check(handle:*mut std::ffi::c_void)->i32;
    fn mlv_identity_review_source_revalidate(handle:*mut std::ffi::c_void,output:*mut NativeObservation)->i32;
    fn mlv_identity_review_source_read(handle:*mut std::ffi::c_void,part:u32,offset:u64,bytes:*mut u8,capacity:usize,read_bytes:*mut usize)->i32;
    fn mlv_identity_review_source_close(handle:*mut std::ffi::c_void)->i32;
}
impl ReviewSourceObservation{
    pub fn matches(&self,expected:&ExpectedInstalledReview)->bool{self.expected==*expected}
    pub fn parts(&self)->&[ReviewSourcePart;5]{&self.parts}
    pub fn check(&self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_review_source_check(self.handle.ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    pub fn revalidate(&mut self)->Result<(),Error>{
        #[cfg(target_os="macos")]{let mut facts=[NativeObservation::default(),NativeObservation::default()];native_result(unsafe{mlv_identity_review_source_revalidate(self.handle.ok_or(Error::Snapshot)?.as_ptr(),facts.as_mut_ptr())})?;admit(&self.expected,facts)}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    pub fn read(&self,part:ReviewFile,offset:u64,bytes:&mut[u8])->Result<usize,Error>{
        if bytes.is_empty()||bytes.len()>65536||offset>self.parts[part as usize].bytes{return Err(Error::Expected);}
        #[cfg(target_os="macos")]{let mut got=0;native_result(unsafe{mlv_identity_review_source_read(self.handle.ok_or(Error::Snapshot)?.as_ptr(),part as u32,offset,bytes.as_mut_ptr(),bytes.len(),&mut got)})?;
            if got>bytes.len()||got as u64>self.parts[part as usize].bytes-offset{return Err(Error::Snapshot);}Ok(got)}
        #[cfg(not(target_os="macos"))]{let _=part;Err(Error::Unavailable)}
    }
    pub fn close(mut self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_review_source_close(self.handle.take().ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{let _=&mut self;Err(Error::Unavailable)}
    }
}
impl Drop for ReviewSourceObservation{fn drop(&mut self){
    #[cfg(target_os="macos")]if let Some(handle)=self.handle.take(){unsafe{mlv_identity_review_source_close(handle.as_ptr());}}
}}
/// Fixed private Root input, opened without execution or caller paths. Both
/// native signing facts and measured resources remain bound to retained FDs.
pub fn inspect_review_source(expected:&ExpectedInstalledReview)->Result<ReviewSourceObservation,Error>{
    #[cfg(target_os="macos")]{
        let mut handle=std::ptr::null_mut();let mut facts=[NativeObservation::default(),NativeObservation::default()];let mut parts=std::array::from_fn(|_|ReviewSourcePart::default());
        native_result(unsafe{mlv_identity_review_source_open(&expected.native,&mut handle,facts.as_mut_ptr(),parts.as_mut_ptr())})?;
        let observed=ReviewSourceObservation{expected:expected.clone(),parts,handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit(expected,facts).and_then(|_|source_parts(expected,&observed.parts)){let _=observed.close();return Err(error);}Ok(observed)
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}

/// Retained private transition tree, distinct from the initial intake and the
/// currently installed Review app. It grants no execution or consent authority.
pub struct ReleaseReviewObservation{inner:ReviewSourceObservation,location:ReleaseLocation}
impl ReleaseReviewObservation{
    pub fn matches(&self,expected:&ExpectedInstalledReview,location:&ReleaseLocation)->bool{self.inner.matches(expected)&&self.location==*location}
    pub fn parts(&self)->&[ReviewSourcePart;5]{self.inner.parts()}
    pub fn check(&self)->Result<(),Error>{self.inner.check()}
    pub fn revalidate(&mut self)->Result<(),Error>{self.inner.revalidate()}
    pub fn read(&self,part:ReviewFile,offset:u64,bytes:&mut[u8])->Result<usize,Error>{self.inner.read(part,offset,bytes)}
    pub fn close(self)->Result<(),Error>{self.inner.close()}
}
pub fn inspect_release_review(expected:&ExpectedInstalledReview,location:&ReleaseLocation)->Result<ReleaseReviewObservation,Error>{
    let _=expected.release_path(location)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_release_review_open(expected:*const NativeInstalledReview,location:*const ReleaseLocation,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation,parts:*mut ReviewSourcePart)->i32;}
        let mut handle=std::ptr::null_mut();let mut facts=[NativeObservation::default(),NativeObservation::default()];let mut parts=std::array::from_fn(|_|ReviewSourcePart::default());
        native_result(unsafe{mlv_identity_release_review_open(&expected.native,location,&mut handle,facts.as_mut_ptr(),parts.as_mut_ptr())})?;
        let inner=ReviewSourceObservation{expected:expected.clone(),parts,handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit(expected,facts).and_then(|_|source_parts(expected,&inner.parts)){let _=inner.close();return Err(error);}
        Ok(ReleaseReviewObservation{inner,location:location.clone()})
    }
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}

#[cfg(test)]
mod tests{
    use super::*;
    fn expected()->ExpectedInstalledReview{ExpectedInstalledReview::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],CapturedReviewPart::new(4096,&"22".repeat(32)).unwrap(),CapturedReviewPart::new(8192,&"33".repeat(32)).unwrap(),&[[7;20]],&[[8;20]]).unwrap()}
    fn facts(e:&ExpectedInstalledReview)->[NativeObservation;2]{[0,1].map(|index|{let v=if index==0{&e.native.review}else{&e.native.verifier};let mut out=NativeObservation{bytes:v.bytes,sha256:v.sha256,count:v.count,..Default::default()};for(i,arch)in e.architectures.iter().enumerate(){out.slices[i]=NativeSlice{cpu:arch.cpu(),algorithm:if *arch==Architecture::Arm64{2}else{4},flags:0x12000,cdhash:e.pins[index][i]};}out})}
    #[test]fn installed_review_expected_has_one_fixed_edition_path_and_closed_roles(){let mut e=expected();assert_eq!(e.path(),Path::new("/Library/Application Support/Milvago/community/Milvago Review.app"));assert_eq!((e.native.review.profile,e.native.verifier.profile),(3,2));assert_eq!(&e.native.review.binary[..21],b"milvago-macos-review\0");e.native.review.edition=1;assert_eq!(e.path(),Path::new("/Library/Application Support/Milvago/commercial/Milvago Review.app"));}
    #[test]fn installed_review_expected_refuses_unmeasured_duplicate_zero_or_extra_pins(){let e=expected();for pins in [vec![],vec![[0;20]],vec![[7;20],[7;20]],vec![[7;20],[8;20]]]{assert!(ExpectedInstalledReview::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],CapturedReviewPart::new(e.native.review.bytes,&hex(&e.native.review.sha256)).unwrap(),CapturedReviewPart::new(e.native.verifier.bytes,&hex(&e.native.verifier.sha256)).unwrap(),&pins,&[[8;20]]).is_err());}}
    #[test]fn installed_review_admission_requires_both_full_signed_executable_identities(){let e=expected();admit(&e,facts(&e)).unwrap();for index in 0..2{for kind in 0..3{let mut f=facts(&e);match kind{0=>f[index].bytes+=1,1=>f[index].sha256[0]^=1,_=>f[index].count=2};assert_eq!(admit(&e,f),Err(Error::Snapshot));}}let [r,v]=facts(&e);assert!(admit(&e,[v,r]).is_err());}
    #[test]fn installed_review_admission_requires_strong_exact_pins_and_library_validation_runtime_flags(){let e=expected();for index in 0..2{for flags in [0,2,0x10000,0x2000,0x12002]{let mut f=facts(&e);f[index].slices[0].flags=flags;assert_eq!(admit(&e,f),Err(Error::Signature));}for algorithm in [0,1,3,5]{let mut f=facts(&e);f[index].slices[0].algorithm=algorithm;assert_eq!(admit(&e,f),Err(Error::Signature));}let mut f=facts(&e);f[index].slices[0].cdhash[0]^=1;assert_eq!(admit(&e,f),Err(Error::Signature));}}
    #[test]fn installed_review_admission_keeps_each_architecture_and_each_role_distinct(){let e=ExpectedInstalledReview::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64,Architecture::Intel64],CapturedReviewPart::new(4096,&"22".repeat(32)).unwrap(),CapturedReviewPart::new(8192,&"33".repeat(32)).unwrap(),&[[7;20],[9;20]],&[[8;20],[10;20]]).unwrap();admit(&e,facts(&e)).unwrap();let mut bad=facts(&e);bad[0].slices[0].cpu=INTEL;assert_eq!(admit(&e,bad),Err(Error::Architecture));}
    #[test]fn installed_review_native_pair_abi_is_explicit(){unsafe extern "C"{fn mlv_installed_review_expected_size()->usize;}assert_eq!(unsafe{mlv_installed_review_expected_size()},std::mem::size_of::<NativeInstalledReview>());}
    #[cfg(not(target_os="macos"))]
    #[test]fn installed_review_cannot_create_a_portable_native_success(){assert_eq!(inspect_installed_review(&expected()).err(),Some(Error::Unavailable));}
}

#[cfg(test)]
mod source_tests{
    use super::*;
    fn expected()->ExpectedInstalledReview{ExpectedInstalledReview::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],CapturedReviewPart::new(4096,&"22".repeat(32)).unwrap(),CapturedReviewPart::new(8192,&"33".repeat(32)).unwrap(),&[[7;20]],&[[8;20]]).unwrap()}
    fn parts(e:&ExpectedInstalledReview)->[ReviewSourcePart;5]{std::array::from_fn(|i|match i{1=>ReviewSourcePart{bytes:e.native.review.bytes,sha256:e.native.review.sha256},2=>ReviewSourcePart{bytes:e.native.verifier.bytes,sha256:e.native.verifier.sha256},_=>ReviewSourcePart{bytes:32,sha256:[4+i as u8;32]}})}
    #[test]fn review_source_expected_path_is_private_fixed_and_distinct_from_installed(){let mut e=expected();assert_ne!(e.source_path(),e.path());assert_eq!(e.source_path(),Path::new("/Library/Application Support/Milvago/community/installation/review-source/Milvago Review.app"));assert_eq!(e.executable_sizes(),[4096,8192]);e.native.review.edition=1;assert_eq!(e.source_path(),Path::new("/Library/Application Support/Milvago/commercial/installation/review-source/Milvago Review.app"));}
    #[test]fn review_source_measurements_bind_both_signed_executable_identities(){let e=expected();source_parts(&e,&parts(&e)).unwrap();for i in [1,2]{let mut p=parts(&e);p[i].bytes+=1;assert_eq!(source_parts(&e,&p),Err(Error::Snapshot));let mut p=parts(&e);p[i].sha256[0]^=1;assert_eq!(source_parts(&e,&p),Err(Error::Snapshot));}}
    #[test]fn review_source_resource_measurements_have_closed_bounds_and_nonzero_hashes(){let e=expected();for(index,limit)in [(0,65536),(3,2*1024*1024),(4,2*1024*1024)]{for size in [0,limit+1,u64::MAX]{let mut p=parts(&e);p[index].bytes=size;assert_eq!(source_parts(&e,&p),Err(Error::Snapshot));}let mut p=parts(&e);p[index].sha256=[0;32];assert_eq!(source_parts(&e,&p),Err(Error::Snapshot));}}
    #[test]fn review_source_measurement_abi_matches_native_file_descriptor_contract(){unsafe extern "C"{fn mlv_review_source_part_size()->usize;}assert_eq!(unsafe{mlv_review_source_part_size()},std::mem::size_of::<ReviewSourcePart>());assert_eq!(ReviewFile::ALL.map(|v|v as u32),[0,1,2,3,4]);}
    #[cfg(not(target_os="macos"))]
    #[test]fn review_source_has_no_portable_native_signature_success(){assert_eq!(inspect_review_source(&expected()).err(),Some(Error::Unavailable));}
    #[cfg(not(target_os="macos"))]
    #[test]fn review_source_reads_refuse_unbounded_requests_before_native_work(){let e=expected();let mut source=ReviewSourceObservation{parts:parts(&e),expected:e};assert_eq!(source.read(ReviewFile::Info,0,&mut[]),Err(Error::Expected));assert_eq!(source.read(ReviewFile::Info,0,&mut vec![0;65537]),Err(Error::Expected));assert_eq!(source.read(ReviewFile::Info,u64::MAX,&mut[0]),Err(Error::Expected));assert_eq!(source.read(ReviewFile::Info,0,&mut[0]),Err(Error::Unavailable));assert_eq!(source.check(),Err(Error::Unavailable));assert_eq!(source.revalidate(),Err(Error::Unavailable));assert_eq!(source.close(),Err(Error::Unavailable));}
}

#[cfg(test)]
mod release_tests{
    use super::*;
    #[test]fn release_review_location_keeps_private_stage_and_two_roles_separate(){
        for edition in [Edition::Community,Edition::Commercial]{
            let e=ExpectedInstalledReview::new(edition,"AAAAAAAAAA","9.99.2",&"11".repeat(32),&[Architecture::Arm64],CapturedReviewPart::new(4096,&"22".repeat(32)).unwrap(),CapturedReviewPart::new(8192,&"33".repeat(32)).unwrap(),&[[7;20]],&[[8;20]]).unwrap();
            for stage in [ReleaseStage::Source,ReleaseStage::Staging]{
                let location=ReleaseLocation::new("12345678-1234-4234-9234-123456789abc",stage).unwrap();
                assert_eq!(e.release_path(&location).unwrap(),location.path(edition).unwrap().join("Milvago Review.app"));
                assert_ne!(e.release_path(&location).unwrap(),e.path());assert_ne!(e.release_path(&location).unwrap(),e.source_path());
                #[cfg(not(target_os="macos"))]assert!(matches!(inspect_release_review(&e,&location),Err(Error::Unavailable)));
            }
        }
    }
}
