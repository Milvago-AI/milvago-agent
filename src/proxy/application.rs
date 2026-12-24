//! Application signature requirements, separate from Milvago's helper policy.
//! Syntax-checked requirements are not OS observations or activation authority.
//! The caller must select them from the complete installed signed catalogue and
//! bind class/vendor/codec registries before accepting an actual retained flow.
use crate::detection::{ApplicationBuild,ApplicationOrigin,ApplicationSigning,QualifiedSystem,SystemArchitecture};
use sha2::{Digest,Sha256};

#[derive(Debug,PartialEq,Eq)]
pub(super) enum Error{Requirement,Version,Signature,System}

// Absence is different from a denied or malformed observation. In particular,
// a sandbox error can never turn an Apple Silicon host into a qualified Intel one.
#[derive(Clone,Copy,PartialEq,Eq)]
pub(super) enum ArchitectureProbe{Value(i32),Absent,Failed}
pub(super) fn architecture(arm:ArchitectureProbe,x86:ArchitectureProbe,translated:ArchitectureProbe)->Result<SystemArchitecture,Error>{
    use ArchitectureProbe::*;
    match arm{
        Value(1)=>Ok(SystemArchitecture::Arm64),
        Value(0)|Absent if x86==Value(1)&&matches!(translated,Value(0)|Absent)=>Ok(SystemArchitecture::X86_64),
        _=>Err(Error::System),
    }
}

#[derive(Clone)]
pub(super) struct ApplicationPolicy{
    pub(super) origin:ApplicationOrigin,
    pub(super) team:String,
    pub(super) identifier:String,
    pub(super) bundle:String,
    pub(super) short:String,
    pub(super) binary:Option<String>,
    pub(super) system_version:String,
    pub(super) system_build:String,
    pub(super) architecture:SystemArchitecture,
    pub(super) cdhash:[u8;20],
}

fn version(value:&str,minimum:usize,maximum:usize)->bool{
    value.len()<=64&&(minimum..=maximum).contains(&value.split('.').count())&&value.split('.').all(|part|
        !part.is_empty()&&part.len()<=10&&(part.len()==1||!part.starts_with('0'))
        &&part.bytes().all(|b|b.is_ascii_digit())&&part.parse::<u32>().is_ok())
}
fn identifier(value:&str,bundle:bool)->bool{
    (1..=255).contains(&value.len())&&(!bundle||value.contains('.'))&&value.split('.').all(|part|
        !part.is_empty()&&part.as_bytes()[0].is_ascii_alphanumeric()&&part.as_bytes()[part.len()-1].is_ascii_alphanumeric()
        &&part.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')))
}
fn hash_text(value:&[u8;20])->String{
    use std::fmt::Write;
    let mut result=String::with_capacity(40);for byte in value{let _=write!(result,"{byte:02x}");}result
}

impl ApplicationPolicy{
    /// The hash is the one observed on this particular NE flow, not an arbitrary
    /// hash chosen from the build's other architectures. This constructor cannot
    /// attest that the observation actually came from NetworkExtension.
    pub(super) fn new(signing:&ApplicationSigning,build:&ApplicationBuild,system:&QualifiedSystem,cdhash:[u8;20])->Result<Self,Error>{
        let(bundle,short,binary)=match(&build.bundle_version,&build.short_version,&build.executable){
            (Some(bundle),Some(short),None)if version(bundle,1,4)&&version(short,1,4)=>(bundle.clone(),short.clone(),None),
            (None,None,Some(binary))if signing.origin==ApplicationOrigin::DeveloperId&&binary.valid()=>(String::new(),String::new(),Some(binary.version.clone())),
            _=>return Err(Error::Requirement),
        };
        let major=system.version.split('.').next().unwrap_or("");
        if signing.team_id.len()!=10||!signing.team_id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())
            ||!identifier(&signing.identifier,binary.is_none())||signing.identifier.starts_with("ai.milvago.")
            ||!version(&system.version,2,3)||!matches!(major,"15"|"26"|"27")
            ||major=="27"&&system.architecture==SystemArchitecture::X86_64
            ||!(1..=32).contains(&system.build.len())||!system.build.bytes().all(|b|b.is_ascii_alphanumeric())
            ||!(1..=4).contains(&build.cdhashes.len())||cdhash==[0;20]
        {return Err(Error::Requirement);}
        let mut seen=std::collections::BTreeSet::new();
        for hash in &build.cdhashes{
            if hash.len()!=40||!hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
                ||hash.bytes().all(|b|b==b'0')||!seen.insert(hash){return Err(Error::Requirement);}
        }
        if !build.cdhashes.contains(&hash_text(&cdhash))
            ||!build.systems.iter().any(|s|s.version==system.version&&s.build==system.build&&s.architecture==system.architecture)
        {return Err(Error::Version);}
        Ok(Self{origin:signing.origin,team:signing.team_id.clone(),identifier:signing.identifier.clone(),
            bundle,short,binary,system_version:system.version.clone(),
            system_build:system.build.clone(),architecture:system.architecture,cdhash})
    }

    pub(super) fn requirement(&self)->String{
        // App Store TeamIdentifier is checked in the signed CodeDirectory facts;
        // its certificate subject is not a Developer ID certificate's OU.
        let issuer=match self.origin{
            ApplicationOrigin::DeveloperId=>format!("certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"{}\"",self.team),
            ApplicationOrigin::AppStore=>"certificate leaf[field.1.2.840.113635.100.6.1.9] exists".into(),
        };
        format!("anchor apple generic and ({issuer}) and identifier \"{}\" and cdhash H\"{}\"",self.identifier,hash_text(&self.cdhash))
    }

    pub(super) fn admits(&self,flags:u32,status:u32,cdhash:&[u8;20])->Result<(),Error>{
        // Target applications may legitimately use JIT or disable library
        // validation. Their exact signed build binds those entitlements. Helpers
        // keep MacPeerPolicy's stricter requirements and never use this policy.
        if flags&0x10000==0||flags&2!=0||status&1==0||status&0x10000000!=0{return Err(Error::Signature);}
        if cdhash!=&self.cdhash{return Err(Error::Version);}Ok(())
    }

    pub(super) fn matches_system(&self,version:&str,build:&str,architecture:SystemArchitecture)->Result<(),Error>{
        if version!=self.system_version||build!=self.system_build||architecture!=self.architecture{return Err(Error::System);}Ok(())
    }

    pub(super) fn digest(&self)->[u8;32]{
        let mut hash=Sha256::new();
        hash.update(if self.binary.is_some(){b"milvago.proxy.macos.executable-requirement.v1\0".as_slice()}else{b"milvago.proxy.macos.application-requirement.v1\0".as_slice()});
        for value in [&self.requirement(),&self.team,&self.bundle,&self.short,&self.system_version,&self.system_build]{
            hash.update((value.len()as u64).to_be_bytes());hash.update(value.as_bytes());
        }
        if let Some(version)=&self.binary{hash.update((version.len()as u64).to_be_bytes());hash.update(version.as_bytes());}
        hash.update([match self.architecture{SystemArchitecture::Arm64=>1,SystemArchitecture::X86_64=>2}]);hash.finalize().into()
    }
}

#[cfg(test)]
pub(super) mod tests{
    use super::*;
    pub(in crate::proxy) fn fixture()->ApplicationPolicy{
        let system=QualifiedSystem{version:"26.1".into(),build:"25B77".into(),architecture:SystemArchitecture::Arm64};
        ApplicationPolicy::new(&ApplicationSigning{origin:ApplicationOrigin::DeveloperId,team_id:"AAAAAAAAAA".into(),identifier:"test.synthetic.application".into()},
            &ApplicationBuild{bundle_version:Some("123.4".into()),short_version:Some("1.2.3".into()),executable:None,cdhashes:vec!["07".repeat(20)],systems:vec![system.clone()]},&system,[7;20]).unwrap()
    }
    pub(in crate::proxy) fn binary_fixture()->ApplicationPolicy{
        let system=QualifiedSystem{version:"26.1".into(),build:"25B77".into(),architecture:SystemArchitecture::Arm64};
        ApplicationPolicy::new(&ApplicationSigning{origin:ApplicationOrigin::DeveloperId,team_id:"AAAAAAAAAA".into(),identifier:"fixture-cli".into()},
            &ApplicationBuild{bundle_version:None,short_version:None,executable:Some(crate::detection::ExecutableBuild{version:"1.2.3".into()}),cdhashes:vec!["07".repeat(20)],systems:vec![system.clone()]},&system,[7;20]).unwrap()
    }
    #[test]fn proxy_application_binary_policy_pins_hash_signer_system_and_distinct_qualification_label(){
        let app=binary_fixture();assert_eq!(app.binary.as_deref(),Some("1.2.3"));assert!(app.bundle.is_empty()&&app.short.is_empty());
        assert!(app.requirement().contains("identifier \"fixture-cli\" and cdhash"));assert_eq!(app.admits(0x10000,1,&[7;20]),Ok(()));
        assert_eq!(app.admits(0x10000,1,&[8;20]),Err(Error::Version));assert_eq!(app.admits(0,1,&[7;20]),Err(Error::Signature));
        assert_eq!(app.matches_system("26.2","25B77",SystemArchitecture::Arm64),Err(Error::System));
        let mut other=binary_fixture();other.binary=Some("1.2.4".into());assert_ne!(app.digest(),other.digest());
        other=binary_fixture();other.binary=None;other.bundle="1.2.3".into();other.short="1.2.3".into();assert_ne!(app.digest(),other.digest());
    }
    #[test]fn proxy_application_binary_policy_refuses_mixed_forms_store_and_invalid_labels(){
        let source=binary_fixture();let system=QualifiedSystem{version:source.system_version.clone(),build:source.system_build.clone(),architecture:source.architecture};
        let signing=ApplicationSigning{origin:source.origin,team_id:source.team.clone(),identifier:source.identifier.clone()};
        let build=ApplicationBuild{bundle_version:None,short_version:None,executable:Some(crate::detection::ExecutableBuild{version:"1.2.3".into()}),cdhashes:vec!["07".repeat(20)],systems:vec![system.clone()]};
        let mut store=signing.clone();store.origin=ApplicationOrigin::AppStore;assert!(ApplicationPolicy::new(&store,&build,&system,[7;20]).is_err());
        for value in ["","a\ncommand","1.2\"","é","-1","a\\path"]{let mut bad=build.clone();bad.executable.as_mut().unwrap().version=value.into();assert!(ApplicationPolicy::new(&signing,&bad,&system,[7;20]).is_err());}
        for field in 0..3{let mut bad=build.clone();match field{0=>bad.bundle_version=Some("".into()),1=>bad.short_version=Some("1.2.3".into()),_=>bad.executable=None};assert!(ApplicationPolicy::new(&signing,&bad,&system,[7;20]).is_err());}
    }
    #[test]fn proxy_application_requirement_pins_origin_identity_and_exact_ne_hash(){
        let mut app=fixture();let developer=app.requirement();assert!(developer.contains("certificate leaf[subject.OU] = \"AAAAAAAAAA\""));
        assert!(developer.ends_with(&format!("and identifier \"test.synthetic.application\" and cdhash H\"{}\"","07".repeat(20))));
        app.origin=ApplicationOrigin::AppStore;let store=app.requirement();assert!(store.contains("100.6.1.9"));assert!(!store.contains("subject.OU"));
        assert_ne!(app.digest(),fixture().digest());
    }
    #[test]fn proxy_application_hardening_never_relaxes_helper_policy(){
        let app=fixture();assert_eq!(app.admits(0x10000,1,&[7;20]),Ok(()));
        for flags in [0,2,0x10002,0x2000]{assert!(app.admits(flags,1,&[7;20]).is_err());}
        assert_eq!(app.admits(0x10000,1,&[8;20]),Err(Error::Version));
        for status in [0,0x10000001]{assert!(app.admits(0x10000,status,&[7;20]).is_err());}
        let helper=crate::proxy::peer::MacPeerPolicy::new("AAAAAAAAAA","test.synthetic.application",vec![[7;20]]).unwrap();
        assert!(helper.admits(0x10000,&[7;20]).is_err());assert!(helper.admits(0x12000,&[7;20]).is_ok());
    }
    #[test]fn proxy_application_architecture_requires_positive_hardware_without_permission_or_rosetta_fallback(){
        use ArchitectureProbe::*;
        assert!(architecture(Value(1),Failed,Failed)==Ok(SystemArchitecture::Arm64));
        for arm in [Value(0),Absent]{for translated in [Value(0),Absent]{assert!(architecture(arm,Value(1),translated)==Ok(SystemArchitecture::X86_64));}}
        for arm in [Failed,Value(-1),Value(2)]{assert!(architecture(arm,Value(1),Absent)==Err(Error::System));}
        for x86 in [Failed,Absent,Value(0),Value(2)]{assert!(architecture(Absent,x86,Absent)==Err(Error::System));}
        for translated in [Failed,Value(1),Value(-1),Value(2)]{assert!(architecture(Absent,Value(1),translated)==Err(Error::System));}
    }
    #[test]fn proxy_application_system_match_is_exact_without_legacy_or_rosetta_aliases(){
        let app=fixture();assert_eq!(app.matches_system("26.1","25B77",SystemArchitecture::Arm64),Ok(()));
        for(version,build,architecture)in[("16.1","25B77",SystemArchitecture::Arm64),("26.1","25B78",SystemArchitecture::Arm64),("26.1","25B77",SystemArchitecture::X86_64)]{
            assert_eq!(app.matches_system(version,build,architecture),Err(Error::System));
        }
    }
    #[test]fn proxy_application_digest_binds_every_version_and_system_dimension(){
        let original=fixture();let expected=original.digest();
        for field in 0..7{let mut other=fixture();match field{
            0=>other.team="BBBBBBBBBB".into(),1=>other.identifier="test.synthetic.other".into(),2=>other.bundle="123.5".into(),
            3=>other.short="1.2.4".into(),4=>other.system_version="26.2".into(),5=>other.system_build="25C44".into(),
            _=>other.architecture=SystemArchitecture::X86_64,
        }assert_ne!(expected,other.digest());}
    }
    #[test]fn proxy_application_constructor_refuses_injection_unknown_system_and_other_build_hash(){
        let source=fixture();let system=QualifiedSystem{version:source.system_version.clone(),build:source.system_build.clone(),architecture:source.architecture};
        let signing=ApplicationSigning{origin:source.origin,team_id:source.team.clone(),identifier:source.identifier.clone()};
        let build=ApplicationBuild{bundle_version:Some(source.bundle.clone()),short_version:Some(source.short.clone()),executable:None,cdhashes:vec!["07".repeat(20)],systems:vec![system.clone()]};
        for value in ["test.\" or true","ai.milvago.helper","test..app","test.é","test.app\0"]{let mut bad=signing.clone();bad.identifier=value.into();assert!(ApplicationPolicy::new(&bad,&build,&system,[7;20]).is_err());}
        for value in ["", "01.2", "26", "26.1.2.3", "16.1", "27.1"]{let mut bad=system.clone();bad.version=value.into();bad.architecture=SystemArchitecture::X86_64;assert!(ApplicationPolicy::new(&signing,&build,&bad,[7;20]).is_err());}
        assert!(ApplicationPolicy::new(&signing,&build,&system,[0;20]).is_err());assert!(ApplicationPolicy::new(&signing,&build,&system,[8;20]).is_err());
        let mut bad=build.clone();bad.cdhashes.push("07".repeat(20));assert!(ApplicationPolicy::new(&signing,&bad,&system,[7;20]).is_err());
        bad=build;bad.systems.clear();assert!(ApplicationPolicy::new(&signing,&bad,&system,[7;20]).is_err());
    }
}
