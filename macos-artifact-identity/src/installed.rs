//! Root-protected installed files, distinct from immutable factory captures.
//! No installed observation converts to a factory or running-process authority.
use super::*;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum InstalledBinaryRole{Agent,Verifier}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ExpectedInstalledBinary{inner:ExpectedAgent,role:InstalledBinaryRole,cdhashes:Vec<[u8;20]>}
impl ExpectedInstalledBinary{
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,role:InstalledBinaryRole,team:&str,release:&str,source:&str,architectures:&[Architecture],bytes:u64,sha256:&str,cdhashes:&[[u8;20]])->Result<Self,Error>{
        let name=match(role,edition){(InstalledBinaryRole::Agent,Edition::Community)=>"milvago-browser-agent",(InstalledBinaryRole::Agent,Edition::Commercial)=>"milvago-commercial-bridge",(InstalledBinaryRole::Verifier,_)=>"milvago-code-verifier"};
        let mut inner=ExpectedAgent::new(edition,team,release,source,name,true,architectures,bytes,sha256)?;
        if role==InstalledBinaryRole::Verifier{inner.native.profile=2;}
        let mut hashes=cdhashes.to_vec();hashes.sort();
        // Each measured architecture contributes its preferred strong digest.
        // Extra version pins cannot stand in for this one installed file.
        if hashes.len()!=inner.architectures.len()||hashes.contains(&[0;20])||hashes.windows(2).any(|p|p[0]==p[1]){return Err(Error::Expected);}
        Ok(Self{inner,role,cdhashes:hashes})
    }
    pub fn release_path(&self,location:&ReleaseLocation)->Result<std::path::PathBuf,Error>{location.artifact_path(self.inner.native.edition,if self.role==InstalledBinaryRole::Agent{0}else{1})}
    pub fn role(&self)->InstalledBinaryRole{self.role}
    pub fn name(&self)->&str{match(self.role,self.inner.native.edition){(InstalledBinaryRole::Agent,0)=>"milvago-browser-agent",(InstalledBinaryRole::Agent,_)=>"milvago-commercial-bridge",(InstalledBinaryRole::Verifier,_)=>"milvago-code-verifier"}}
    pub fn bytes(&self)->u64{self.inner.native.bytes}
    pub fn sha256(&self)->&[u8;32]{&self.inner.native.sha256}
    pub fn path(&self)->std::path::PathBuf{std::path::Path::new("/Library/Application Support/Milvago").join(if self.inner.native.edition==0{"community"}else{"commercial"}).join("bin").join(self.name())}
    pub fn binary_source_path(&self)->std::path::PathBuf{std::path::Path::new("/Library/Application Support/Milvago").join(if self.inner.native.edition==0{"community"}else{"commercial"}).join("installation/binary-source").join(self.name())}
}
/// Point-in-time signing and byte checks under trusted Root path protection.
/// This is not an APFS immutable capture, source provenance or execution permit.
pub struct InstalledBinaryObservation{expected:ExpectedInstalledBinary}
impl InstalledBinaryObservation{pub fn matches(&self,expected:&ExpectedInstalledBinary)->bool{self.expected==*expected}}
fn admit_facts(expected:&ExpectedInstalledBinary,facts:NativeObservation)->Result<(),Error>{
    if facts.count!=expected.inner.native.count||facts.bytes!=expected.bytes()||&facts.sha256!=expected.sha256(){return Err(Error::Snapshot);}
    let mut hashes=Vec::new();
    for(index,architecture)in expected.inner.architectures.iter().enumerate(){let slice=facts.slices[index];
        if slice.cpu!=architecture.cpu(){return Err(Error::Architecture);}
        if !matches!(slice.algorithm,2|4)||slice.flags&0x12000!=0x12000||slice.flags&2!=0||slice.cdhash==[0;20]{return Err(Error::Signature);}hashes.push(slice.cdhash);
    }
    hashes.sort();if hashes!=expected.cdhashes{return Err(Error::Signature);}
    Ok(())
}
fn admit_installed(expected:&ExpectedInstalledBinary,facts:NativeObservation)->Result<InstalledBinaryObservation,Error>{
    admit_facts(expected,facts)?;Ok(InstalledBinaryObservation{expected:expected.clone()})
}
/// A protected, nonexecutable incoming file. No conversion to installed,
/// immutable factory, signer, live-process or execution authority is provided.
pub struct BinarySourceObservation{expected:ExpectedInstalledBinary}
impl BinarySourceObservation{pub fn matches(&self,expected:&ExpectedInstalledBinary)->bool{self.expected==*expected}}
fn admit_source(expected:&ExpectedInstalledBinary,facts:NativeObservation)->Result<BinarySourceObservation,Error>{
    admit_facts(expected,facts)?;Ok(BinarySourceObservation{expected:expected.clone()})
}
/// A point-in-time observation at one transition location. The coordinator
/// must retain its own file descriptors and check them around this observer.
pub struct ReleaseBinaryObservation{expected:ExpectedInstalledBinary,location:ReleaseLocation}
impl ReleaseBinaryObservation{
    pub fn matches(&self,expected:&ExpectedInstalledBinary,location:&ReleaseLocation)->bool{self.expected==*expected&&self.location==*location}
}
pub fn inspect_release_binary(expected:&ExpectedInstalledBinary,location:&ReleaseLocation)->Result<ReleaseBinaryObservation,Error>{
    let _=expected.release_path(location)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_release_binary(expected:*const NativeExpected,location:*const ReleaseLocation,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();native_result(unsafe{mlv_identity_inspect_release_binary(&expected.inner.native,location,&mut facts)})?;
        admit_facts(expected,facts)?;Ok(ReleaseBinaryObservation{expected:expected.clone(),location:location.clone()})
    }
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}
pub fn inspect_binary_source(expected:&ExpectedInstalledBinary)->Result<BinarySourceObservation,Error>{
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_binary_source(expected:*const NativeExpected,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();native_result(unsafe{mlv_identity_inspect_binary_source(&expected.inner.native,&mut facts)})?;admit_source(expected,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}
/// Root installer operation only. The native implementation derives the fixed
/// path itself and retains/rechecks every protected path descriptor. Its caller
/// must supervise blocking Security/filesystem work and serialize installation.
pub fn inspect_installed_binary(expected:&ExpectedInstalledBinary)->Result<InstalledBinaryObservation,Error>{
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_inspect_installed(expected:*const NativeExpected,output:*mut NativeObservation)->i32;}
        let mut facts=NativeObservation::default();native_result(unsafe{mlv_identity_inspect_installed(&expected.inner.native,&mut facts)})?;admit_installed(expected,facts)
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}
#[cfg(test)]
mod tests{
    use super::*;
    fn expected()->ExpectedInstalledBinary{ExpectedInstalledBinary::new(Edition::Community,InstalledBinaryRole::Agent,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],4096,&"22".repeat(32),&[[7;20]]).unwrap()}
    fn facts(e:&ExpectedInstalledBinary)->NativeObservation{let mut out=NativeObservation{bytes:e.bytes(),sha256:*e.sha256(),count:1,..Default::default()};out.slices[0]=NativeSlice{cpu:ARM,algorithm:2,flags:0x12000,cdhash:[7;20]};out}
    #[test]fn installed_binary_expected_has_only_fixed_edition_and_role_paths(){
        let e=expected();assert_eq!(e.path(),Path::new("/Library/Application Support/Milvago/community/bin/milvago-browser-agent"));assert_eq!(e.inner.native.profile,1);
        let v=ExpectedInstalledBinary::new(Edition::Commercial,InstalledBinaryRole::Verifier,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],4096,&"22".repeat(32),&[[7;20]]).unwrap();assert_eq!(v.path(),Path::new("/Library/Application Support/Milvago/commercial/bin/milvago-code-verifier"));assert_eq!(v.inner.native.profile,2);assert_ne!(v,e);
    }
    #[test]fn installed_binary_expected_refuses_extra_duplicate_or_zero_pins(){
        for pins in [vec![],vec![[0;20]],vec![[7;20],[7;20]],vec![[7;20],[8;20]]]{assert!(ExpectedInstalledBinary::new(Edition::Community,InstalledBinaryRole::Agent,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],4096,&"22".repeat(32),&pins).is_err());}
    }
    #[test]fn installed_binary_observation_binds_exact_capture_and_architecture(){
        let e=expected();assert!(admit_installed(&e,facts(&e)).unwrap().matches(&e));
        for which in 0..4{let mut f=facts(&e);match which{0=>f.bytes+=1,1=>f.sha256=[3;32],2=>f.count=2,_=>f.slices[0].cpu=INTEL}assert!(admit_installed(&e,f).is_err());}
    }
    #[test]fn installed_binary_observation_refuses_unpinned_weak_or_incompatible_peer_flags(){
        let e=expected();for which in 0..6{let mut f=facts(&e);match which{0=>f.slices[0].cdhash=[8;20],1=>f.slices[0].algorithm=1,2=>f.slices[0].flags=0x10000,3=>f.slices[0].flags=0x2000,4=>f.slices[0].flags|=2,_=>f.slices[0].cdhash=[0;20]}assert!(admit_installed(&e,f).is_err());}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn installed_binary_has_no_portable_native_success(){assert!(matches!(inspect_installed_binary(&expected()),Err(Error::Unavailable)));}
    #[test]fn binary_source_paths_are_fixed_private_edition_and_role_paths(){
        for edition in [Edition::Community,Edition::Commercial]{for role in [InstalledBinaryRole::Agent,InstalledBinaryRole::Verifier]{
            let e=ExpectedInstalledBinary::new(edition,role,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],4096,&"22".repeat(32),&[[7;20]]).unwrap();
            let prefix=if edition==Edition::Community{"community"}else{"commercial"};assert_eq!(e.binary_source_path(),Path::new("/Library/Application Support/Milvago").join(prefix).join("installation/binary-source").join(e.name()));assert_ne!(e.binary_source_path(),e.path());
        }}
    }
    #[test]fn binary_source_admission_keeps_exact_measured_bytes_and_identity(){
        let e=expected();assert!(admit_source(&e,facts(&e)).unwrap().matches(&e));
        for which in 0..5{let mut f=facts(&e);match which{0=>f.bytes+=1,1=>f.sha256=[3;32],2=>f.count=2,3=>f.slices[0].cpu=INTEL,_=>f.slices[0].cdhash=[8;20]}assert!(admit_source(&e,f).is_err());}
    }
    #[test]fn binary_source_admission_never_downgrades_installed_signing_flags(){
        let e=expected();for(flags,algorithm)in [(0x10000,2),(0x12002,2),(0x12000,1),(0,4)]{let mut f=facts(&e);f.slices[0].flags=flags;f.slices[0].algorithm=algorithm;assert!(admit_source(&e,f).is_err());}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn binary_source_has_no_portable_native_success(){assert!(matches!(inspect_binary_source(&expected()),Err(Error::Unavailable)));}
}

#[cfg(test)]
mod release_tests{
    use super::*;
    #[test]fn release_binary_location_keeps_private_stage_and_expected_role_separate(){
        for edition in [Edition::Community,Edition::Commercial]{for role in [InstalledBinaryRole::Agent,InstalledBinaryRole::Verifier]{
            let e=ExpectedInstalledBinary::new(edition,role,"AAAAAAAAAA","9.99.2",&"11".repeat(32),&[Architecture::Arm64],4096,&"22".repeat(32),&[[7;20]]).unwrap();
            for stage in [ReleaseStage::Source,ReleaseStage::Staging]{
                let location=ReleaseLocation::new("12345678-1234-4234-9234-123456789abc",stage).unwrap();
                assert_eq!(e.release_path(&location).unwrap(),location.path(edition).unwrap().join(e.name()));
                assert_ne!(e.release_path(&location).unwrap(),e.path());assert_ne!(e.release_path(&location).unwrap(),e.binary_source_path());
                #[cfg(not(target_os="macos"))]assert!(matches!(inspect_release_binary(&e,&location),Err(Error::Unavailable)));
            }
        }}
    }
}
