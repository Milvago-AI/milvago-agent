use super::*;
fn part(bytes:u64,n:u8)->CapturedReviewPart{CapturedReviewPart::new(bytes,&hex(&[n;32])).unwrap()}
fn pins()->Vec<u8>{serde_json::to_vec(&serde_json::json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent":{"cdhashes":["11".repeat(20)]}})).unwrap()}
fn expected()->ExpectedProviderBundle{let raw=pins();ExpectedProviderBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],part(4096,1),part(2048,2),part(raw.len()as u64,3),&raw,part(1024,4),part(2048,5),std::array::from_fn(|i|part(100,6+i as u8))).unwrap()}
fn facts(e:&ExpectedProviderBundle)->NativeObservation{let mut facts=NativeObservation{bytes:e.provider.native.bytes,sha256:e.provider.native.sha256,count:e.provider.native.count,..Default::default()};for i in 0..facts.count as usize{facts.slices[i]=NativeSlice{cpu:e.provider.native.cpus[i],algorithm:2,flags:RUNTIME,cdhash:[0x11+i as u8;20]};}facts}
#[test]fn provider_expectation_uses_its_own_role_and_fixed_binary(){let e=expected();assert_eq!(e.native.provider.profile,4);assert_eq!(e.provider.native.binary[..22],b"milvago-network-proxy\0"[..]);assert_eq!(e.name(),"ai.milvago.community.network-proxy.systemextension");}
#[test]fn provider_expected_capture_limits_and_complete_total_are_closed(){
    let e=expected();let raw=pins();
    for which in 0..6{
        let(exe,info,pin,profile,seal,locales)=(if which==0{part(LIMIT,1)}else{part(4096,1)},if which==1{part(65537,2)}else{part(2048,2)},if which==2{part(raw.len()as u64+1,3)}else{part(raw.len()as u64,3)},if which==3{part(1048577,4)}else{part(1024,4)},if which==4{part(2097153,5)}else{part(2048,5)},std::array::from_fn(|i|part(if which==5&&i==3{4097}else{100},6+i as u8)));
        assert!(ExpectedProviderBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],exe,info,pin,&raw,profile,seal,locales).is_err());
    }
    assert_eq!(e.native.pins_size as usize,raw.len());
}
#[test]fn provider_pins_require_exact_edition_team_release_and_canonical_bytes(){
    let raw=pins();assert!(expected_pins(&raw,Edition::Community,"AAAAAAAAAA","9.99.1").is_ok());
    for(edition,team,release)in[(Edition::Commercial,"AAAAAAAAAA","9.99.1"),(Edition::Community,"BBBBBBBBBB","9.99.1"),(Edition::Community,"AAAAAAAAAA","9.99.2")]{assert!(expected_pins(&raw,edition,team,release).is_err());}
    let mut padded=raw.clone();padded.push(b' ');assert!(expected_pins(&padded,Edition::Community,"AAAAAAAAAA","9.99.1").is_err());
    let duplicate=format!("{{\"schema\":1,{}",std::str::from_utf8(&raw).unwrap().strip_prefix('{').unwrap());assert!(expected_pins(duplicate.as_bytes(),Edition::Community,"AAAAAAAAAA","9.99.1").is_err());
}
#[test]fn provider_pins_reject_unqualified_hashes_and_unknown_fields(){
    let original:serde_json::Value=serde_json::from_slice(&pins()).unwrap();
    for hashes in [serde_json::json!([]),serde_json::json!(["00".repeat(20)]),serde_json::json!(["AA".repeat(20)]),serde_json::json!(["11".repeat(20),"11".repeat(20)]),serde_json::json!([{"image":"bad"}]),serde_json::json!(vec!["11".repeat(20);5])]{let mut value=original.clone();value["agent"]["cdhashes"]=hashes;assert!(expected_pins(&serde_json::to_vec(&value).unwrap(),Edition::Community,"AAAAAAAAAA","9.99.1").is_err());}
    let mut value=original;value["service_uid"]=serde_json::json!(501);assert!(expected_pins(&serde_json::to_vec(&value).unwrap(),Edition::Community,"AAAAAAAAAA","9.99.1").is_err());
}
#[test]fn provider_observation_binds_all_expected_resource_captures(){
    let e=expected();let observed=admit_provider(&e,facts(&e)).unwrap();assert!(observed.matches(&e));
    assert_eq!(observed.architectures()[0].architecture(),Architecture::Arm64);assert_eq!(observed.executable_bytes(),4096);
    for which in 0..8{let mut changed=e.clone();let target=match which{0=>&mut changed.native.info,1=>&mut changed.native.pins,2=>&mut changed.native.profile,3=>&mut changed.native.seal,i=>&mut changed.native.locales[i-4]};*target=part(target.bytes(),31);assert!(!observed.matches(&changed));}
}
#[test]fn provider_observation_refuses_wrong_architecture_flags_and_file_identity(){
    let e=expected();for which in 0..7{let mut f=facts(&e);match which{0=>f.bytes+=1,1=>f.sha256[0]^=1,2=>f.count=0,3=>f.slices[0].cpu=INTEL,4=>f.slices[0].algorithm=1,5=>f.slices[0].flags|=2,_=>f.slices[0].cdhash=[0;20]};assert!(admit_provider(&e,f).is_err());}
}
#[test]fn provider_c_abi_matches_rust_capture_layout(){
    unsafe extern "C"{fn mlv_provider_expected_size()->usize;fn mlv_provider_locales_offset()->usize;fn mlv_provider_pins_offset()->usize;}
    assert_eq!(unsafe{mlv_provider_expected_size()},std::mem::size_of::<NativeProviderExpected>());
    assert_eq!(unsafe{mlv_provider_locales_offset()},std::mem::offset_of!(NativeProviderExpected,locales));assert_eq!(unsafe{mlv_provider_pins_offset()},std::mem::offset_of!(NativeProviderExpected,pins_bytes));
}
#[test]fn provider_bundle_path_cannot_alias_an_agent_review_or_other_edition(){
    let e=expected();for path in ["/fixture/Milvago Review.app","/fixture/milvago-network-proxy","/fixture/ai.milvago.commercial.network-proxy.systemextension","relative/ai.milvago.community.network-proxy.systemextension"]{assert_eq!(inspect_provider_bundle(&e,Path::new(path)).err(),Some(Error::Expected));}
}
#[cfg(not(target_os="macos"))]
#[test]fn provider_observation_cannot_be_manufactured_without_native_macos(){let e=expected();assert_eq!(inspect_provider_bundle(&e,Path::new("/fixture/ai.milvago.community.network-proxy.systemextension")).err(),Some(Error::Unavailable));}

fn unsigned(e:&ExpectedProviderBundle)->ExpectedUnsignedProviderBundle{ExpectedUnsignedProviderBundle::new(part(1024,23),e.native.info.clone(),e.native.pins.clone(),e.native.profile.clone(),e.native.locales.clone()).unwrap()}
#[test]fn provider_unsigned_capture_types_and_c_abi_are_bounded(){
    let e=expected();let u=unsigned(&e);assert_eq!(u.executable().bytes(),1024);
    unsafe extern "C"{fn mlv_provider_unsigned_size()->usize;fn mlv_provider_unsigned_locales_offset()->usize;}
    assert_eq!(unsafe{mlv_provider_unsigned_size()},std::mem::size_of::<ExpectedUnsignedProviderBundle>());
    assert_eq!(unsafe{mlv_provider_unsigned_locales_offset()},std::mem::offset_of!(ExpectedUnsignedProviderBundle,locales));
    for which in 0..6{assert!(ExpectedUnsignedProviderBundle::new(part(if which==0{63}else if which==5{LIMIT}else{1024},23),part(if which==1{65537}else{2048},2),part(if which==2{8193}else{100},3),part(if which==3{1048577}else{1024},4),std::array::from_fn(|i|part(if which==4&&i==3{4097}else{100},6+i as u8))).is_err());}
}
#[test]fn provider_build_expectation_requires_unchanged_resources_and_one_thin_slice(){
    let e=expected();let u=unsigned(&e);assert!(u.compatible(&e));
    for which in 0..7{for length in [false,true]{let mut changed=u.clone();let target=match which{0=>&mut changed.info,1=>&mut changed.pins,2=>&mut changed.profile,i=>&mut changed.locales[i-3]};*target=part(target.bytes()+u64::from(length),31);assert!(!changed.compatible(&e));}}
    let mut changed=u.clone();changed.executable=part(e.native.provider.bytes,23);assert!(!changed.compatible(&e));
    let mut fat=e.clone();fat.native.provider.count=2;fat.native.provider.cpus[1]=INTEL;assert!(!u.compatible(&fat));
}
#[test]fn provider_build_observation_binds_both_independent_captures(){
    let e=expected();let u=unsigned(&e);let observed=admit_provider_build(&e,&u,facts(&e)).unwrap();assert!(observed.matches(&e,&u));assert!(observed.signed().matches(&e));assert_eq!(observed.unsigned(),&u);
    let mut changed=u.clone();changed.executable=part(u.executable.bytes(),24);assert!(!observed.matches(&e,&changed));
    let mut changed=e.clone();changed.native.seal=part(e.native.seal.bytes(),31);assert!(!observed.matches(&changed,&u));
    let mut bad=facts(&e);bad.slices[0].flags=0;assert!(admit_provider_build(&e,&u,bad).is_err());
}
#[test]fn provider_build_has_no_portable_fallback_and_refuses_wrong_paths(){
    let e=expected();let u=unsigned(&e);let a=Path::new("/input/ai.milvago.community.network-proxy.systemextension");let b=Path::new("/signed/ai.milvago.community.network-proxy.systemextension");
    assert_eq!(inspect_provider_bundle_build(&e,&u,a,a).err(),Some(Error::Expected));
    for wrong in ["/input/Milvago Review.app","/input/ai.milvago.commercial.network-proxy.systemextension","relative/ai.milvago.community.network-proxy.systemextension"]{assert_eq!(inspect_provider_bundle_build(&e,&u,Path::new(wrong),b).err(),Some(Error::Expected));assert_eq!(inspect_provider_bundle_build(&e,&u,a,Path::new(wrong)).err(),Some(Error::Expected));}
    #[cfg(not(target_os="macos"))]assert_eq!(inspect_provider_bundle_build(&e,&u,a,b).err(),Some(Error::Unavailable));
}

struct DeltaFixture{root:std::path::PathBuf,input:[std::fs::File;8],output:[std::fs::File;8],before:ExpectedUnsignedProviderBundle,after:NativeProviderExpected}
impl DeltaFixture{
    fn new(cpu:u32)->Self{
        use std::io::Write;use std::os::unix::fs::OpenOptionsExt;
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let tmp=std::path::PathBuf::from(std::env::var("TMPDIR").unwrap());let scratch=std::path::PathBuf::from(std::env::var("MILVAGO_IDENTITY_TEST_SCRATCH").unwrap());assert!(scratch.is_absolute()&&scratch.file_name()==Some(std::ffi::OsStr::new("scratch"))&&tmp.starts_with(scratch));
        let root=tmp.join(format!("provider-delta-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));std::fs::create_dir(&root).unwrap();
        let(raw,signed)=crate::correspondence::tests::fixture(cpu,8192);let mut after=expected().native;after.provider.cpus[0]=cpu;after.provider.bytes=signed.len()as u64;
        let before=ExpectedUnsignedProviderBundle::new(part(raw.len()as u64,23),after.info.clone(),after.pins.clone(),after.profile.clone(),after.locales.clone()).unwrap();
        let parts=[&before.info,&before.executable,&before.pins,&before.locales[0],&before.locales[1],&before.locales[2],&before.locales[3],&before.profile];
        let mut make=|tree:&str|std::array::from_fn(|i|{let mut file=std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(root.join(format!("{tree}-{i}"))).unwrap();let data=if i==1{if tree=="input"{raw.clone()}else{signed.clone()}}else{vec![0x20+i as u8;parts[i].bytes()as usize]};file.write_all(&data).unwrap();file});
        let input=make("input");let output=make("output");Self{root,input,output,before,after}
    }
    fn descriptors(&self)->([i32;8],[i32;8]){use std::os::fd::AsRawFd;(self.input.each_ref().map(|f|f.as_raw_fd()),self.output.each_ref().map(|f|f.as_raw_fd()))}
    fn compare(&self)->bool{let(a,b)=self.descriptors();self.compare_fds(&a,&b)}
    fn compare_fds(&self,a:&[i32;8],b:&[i32;8])->bool{unsafe extern "C"{fn mlv_provider_bundle_delta(input:*const i32,output:*const i32,before:*const ExpectedUnsignedProviderBundle,after:*const NativeProviderExpected)->i32;}unsafe{mlv_provider_bundle_delta(a.as_ptr(),b.as_ptr(),&self.before,&self.after)==1}}
}
impl Drop for DeltaFixture{fn drop(&mut self){std::fs::remove_dir_all(&self.root).unwrap();}}
#[test]fn provider_bundle_delta_accepts_only_all_eight_prepared_payloads(){for cpu in [ARM,INTEL]{let f=DeltaFixture::new(cpu);assert!(f.compare());}}
#[test]fn provider_bundle_delta_refuses_either_code_and_every_resource_change(){
    use std::os::unix::fs::FileExt;
    for cpu in [ARM,INTEL]{let f=DeltaFixture::new(cpu);assert!(f.compare());for side in [&f.input,&f.output]{for i in 0..8{let at=if i==1{512}else{0};let mut byte=[0];side[i].read_exact_at(&mut byte,at).unwrap();side[i].write_all_at(&[byte[0]^1],at).unwrap();assert!(!f.compare(),"side payload {i}");side[i].write_all_at(&byte,at).unwrap();assert!(f.compare());}}}
}
#[test]fn provider_bundle_delta_refuses_aliases_wrong_captures_roles_and_architectures(){
    let mut f=DeltaFixture::new(ARM);assert!(f.compare());let(a,b)=f.descriptors();
    for i in 0..8{let mut alias=b;alias[i]=a[i];assert!(!f.compare_fds(&a,&alias));let mut missing=a;missing[i]=-1;assert!(!f.compare_fds(&missing,&b));}
    let original=f.before.clone();f.before.executable=part(f.before.executable.bytes()+1,23);assert!(!f.compare());f.before=original.clone();
    for i in 0..7{let target=match i{0=>&mut f.before.info,1=>&mut f.before.pins,2=>&mut f.before.profile,i=>&mut f.before.locales[i-3]};*target=part(target.bytes(),31);assert!(!f.compare());f.before=original.clone();}
    let original=f.after.clone();for which in 0..3{f.after=original.clone();match which{0=>f.after.provider.profile=3,1=>f.after.provider.count=2,_=>f.after.provider.cpus[0]=0};assert!(!f.compare());}f.after=original;assert!(f.compare());
    let size=f.output[7].metadata().unwrap().len();f.output[7].set_len(size-1).unwrap();assert!(!f.compare());
}
