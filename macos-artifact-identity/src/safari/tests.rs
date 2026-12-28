use super::*;
fn part(bytes:u64,n:u8)->CapturedReviewPart{CapturedReviewPart::new(bytes,&hex(&[n;32])).unwrap()}
fn pins()->Vec<u8>{serde_json::to_vec(&serde_json::json!({"schema":1,"edition":"community","release":"9.99.1","team_id":"AAAAAAAAAA","agent_cdhashes":["11".repeat(20)]})).unwrap()}
fn expected()->ExpectedSafariBundle{ExpectedSafariBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],part(4096,1),part(1024,2),part(1024,3),std::array::from_fn(|i|part(100,4+i as u8)),&pins()).unwrap()}
fn facts(e:&ExpectedSafariBundle)->NativeObservation{let mut v=NativeObservation{bytes:e.safari.native.bytes,sha256:e.safari.native.sha256,count:e.safari.native.count,..Default::default()};for i in 0..v.count as usize{v.slices[i]=NativeSlice{cpu:e.safari.native.cpus[i],algorithm:2,flags:RUNTIME,cdhash:[17+i as u8;20]};}v}
#[test]fn safari_expectation_has_a_distinct_role_and_closed_resource_names(){let e=expected();assert_eq!(e.native.safari.profile,5);assert_eq!(e.native.safari.binary.split(|b|*b==0).next().unwrap(),b"milvago-safari-extension");assert_eq!(SAFARI_RESOURCES.len(),SAFARI_RESOURCE_COUNT);assert_eq!(SAFARI_RESOURCES[0],"manifest.json");assert_eq!(SAFARI_RESOURCES[SAFARI_RESOURCE_COUNT-1],"Inter-OFL.txt");assert_eq!(SAFARI_RESOURCES.iter().collect::<std::collections::BTreeSet<_>>().len(),SAFARI_RESOURCE_COUNT);}
#[test]fn safari_capture_constructor_bounds_each_payload_and_complete_resource_total(){
    let raw=pins();for which in 0..6{
        let resources=std::array::from_fn(|i|part(if which==2&&i==SAFARI_RESOURCE_COUNT-1{2097153}else if which==3{2097152}else{100},4+i as u8));
        assert!(ExpectedSafariBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],part(if which==0{LIMIT}else{4096},1),part(if which==1{16385}else{1024},2),part(if which==4{2097153}else{1024},3),resources,if which==5{b""}else{&raw}).is_err());
    }
}
#[test]fn safari_commercial_and_universal_expected_context_remain_distinct(){
    let mut value:serde_json::Value=serde_json::from_slice(&pins()).unwrap();value["edition"]=serde_json::json!("commercial");let raw=serde_json::to_vec(&value).unwrap();
    let e=ExpectedSafariBundle::new(Edition::Commercial,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Intel64,Architecture::Arm64],part(4096,1),part(1024,2),part(1024,3),std::array::from_fn(|i|part(100,4+i as u8)),&raw).unwrap();
    assert_eq!(e.native.safari.edition,1);assert_eq!(e.native.safari.cpus,[ARM,INTEL]);let observed=admit_safari(&e,facts(&e)).unwrap();assert!(observed.matches(&e));assert_eq!(observed.architectures().len(),2);assert!(!observed.matches(&expected()));
}
#[test]fn safari_pins_require_the_exact_context_and_canonical_sorted_unique_hashes(){
    let raw=pins();assert!(expected_pins(&raw,Edition::Community,"AAAAAAAAAA","9.99.1").is_ok());
    for(e,t,r)in[(Edition::Commercial,"AAAAAAAAAA","9.99.1"),(Edition::Community,"BBBBBBBBBB","9.99.1"),(Edition::Community,"AAAAAAAAAA","9.99.2")]{assert!(expected_pins(&raw,e,t,r).is_err());}
    let original:serde_json::Value=serde_json::from_slice(&raw).unwrap();
    for value in [serde_json::json!([]),serde_json::json!(["00".repeat(20)]),serde_json::json!(["AA".repeat(20)]),serde_json::json!(["22".repeat(20),"11".repeat(20)]),serde_json::json!(["11".repeat(20),"11".repeat(20)]),serde_json::json!([{"image":"bad"}]),serde_json::json!(vec!["11".repeat(20);5])]{let mut changed=original.clone();changed["agent_cdhashes"]=value;assert!(expected_pins(&serde_json::to_vec(&changed).unwrap(),Edition::Community,"AAAAAAAAAA","9.99.1").is_err());}
    let mut changed=original;changed["agent_cdhashes"]=serde_json::json!(["11".repeat(20),"22".repeat(20)]);assert!(expected_pins(&serde_json::to_vec(&changed).unwrap(),Edition::Community,"AAAAAAAAAA","9.99.1").is_ok());
}
#[test]fn safari_pins_refuse_duplicate_unknown_wrong_types_and_noncanonical_bytes(){
    let raw=pins();let mut padded=raw.clone();padded.push(b' ');let duplicate=format!("{{\"schema\":1,{}",std::str::from_utf8(&raw).unwrap().strip_prefix('{').unwrap());
    for bytes in [padded,duplicate.into_bytes(),vec![b'x';16385]]{assert!(expected_pins(&bytes,Edition::Community,"AAAAAAAAAA","9.99.1").is_err());}
    for(key,value)in[("schema",serde_json::json!(true)),("source",serde_json::json!("foreign")),("release",serde_json::json!({"image":"bad"})),("agent_cdhashes",serde_json::json!("11"))]{let mut changed:serde_json::Value=serde_json::from_slice(&raw).unwrap();changed[key]=value;assert!(expected_pins(&serde_json::to_vec(&changed).unwrap(),Edition::Community,"AAAAAAAAAA","9.99.1").is_err());}
}
#[test]fn safari_observation_binds_every_resource_and_both_other_captures(){
    let e=expected();let observed=admit_safari(&e,facts(&e)).unwrap();assert!(observed.matches(&e));assert_eq!(observed.resources().len(),SAFARI_RESOURCE_COUNT);assert_eq!(observed.executable_bytes(),4096);assert_eq!(observed.architectures()[0].architecture(),Architecture::Arm64);
    for i in 0..2+SAFARI_RESOURCE_COUNT{let mut changed=e.clone();let target=if i==0{&mut changed.native.info}else if i==1{&mut changed.native.seal}else{&mut changed.native.resources[i-2]};*target=part(target.bytes(),39);assert!(!observed.matches(&changed));}
    let mut changed=e.clone();changed.native.pins_bytes[0]^=1;assert!(!observed.matches(&changed));
}
#[test]fn safari_observation_refuses_changed_file_architecture_and_signature_facts(){let e=expected();for which in 0..8{let mut f=facts(&e);match which{0=>f.bytes+=1,1=>f.sha256[0]^=1,2=>f.count=0,3=>f.slices[0].cpu=INTEL,4=>f.slices[0].algorithm=1,5=>f.slices[0].flags|=2,6=>f.slices[0].flags=0,_=>f.slices[0].cdhash=[0;20]};assert!(admit_safari(&e,f).is_err());}}
#[test]fn safari_c_abi_matches_the_large_closed_capture_layout(){
    unsafe extern "C"{fn mlv_safari_expected_size()->usize;fn mlv_safari_resources_offset()->usize;fn mlv_safari_pins_offset()->usize;}
    assert_eq!(unsafe{mlv_safari_expected_size()},std::mem::size_of::<NativeSafariExpected>());assert_eq!(unsafe{mlv_safari_resources_offset()},std::mem::offset_of!(NativeSafariExpected,resources));assert_eq!(unsafe{mlv_safari_pins_offset()},std::mem::offset_of!(NativeSafariExpected,pins_bytes));
}
#[test]fn safari_public_api_refuses_other_roles_and_noncanonical_paths(){let e=expected();for p in ["/fixture/Milvago Review.app","/fixture/milvago-agent","/fixture/Other.appex","relative/Milvago Safari.appex","/fixture/../Milvago Safari.appex"]{assert_eq!(inspect_safari_bundle(&e,Path::new(p)).err(),Some(Error::Expected));}}
#[cfg(not(target_os="macos"))]
#[test]fn safari_has_no_portable_cryptographic_observation_fallback(){assert_eq!(inspect_safari_bundle(&expected(),Path::new("/fixture/Milvago Safari.appex")).err(),Some(Error::Unavailable));}

fn unsigned(e:&ExpectedSafariBundle)->ExpectedUnsignedSafariBundle{ExpectedUnsignedSafariBundle::new(part(1024,42),e.native.info.clone(),e.native.resources.clone()).unwrap()}
#[test]fn safari_unsigned_constructor_and_c_abi_bound_every_payload(){
    let e=expected();let u=unsigned(&e);assert_eq!(u.executable().bytes(),1024);assert_eq!(u.resources().len(),SAFARI_RESOURCE_COUNT);
    unsafe extern "C"{fn mlv_safari_unsigned_size()->usize;fn mlv_safari_unsigned_resources_offset()->usize;}
    assert_eq!(unsafe{mlv_safari_unsigned_size()},std::mem::size_of::<ExpectedUnsignedSafariBundle>());assert_eq!(unsafe{mlv_safari_unsigned_resources_offset()},std::mem::offset_of!(ExpectedUnsignedSafariBundle,resources));
    for which in 0..5{assert!(ExpectedUnsignedSafariBundle::new(part(if which==0{63}else if which==4{LIMIT}else{1024},42),part(if which==1{16385}else{1024},2),std::array::from_fn(|i|part(if which==2&&i==SAFARI_RESOURCE_COUNT-1{2097153}else if which==3{2097152}else{100},4+i as u8))).is_err());}
}
#[test]fn safari_build_requires_every_unchanged_resource_and_one_thin_architecture(){
    let e=expected();let u=unsigned(&e);assert!(u.compatible(&e));
    for i in 0..1+SAFARI_RESOURCE_COUNT{for length in [false,true]{let mut changed=u.clone();let p=if i==0{&mut changed.info}else{&mut changed.resources[i-1]};*p=part(p.bytes()+u64::from(length),43);assert!(!changed.compatible(&e));}}
    let mut changed=u.clone();changed.executable=part(e.native.safari.bytes,42);assert!(!changed.compatible(&e));
    let mut fat=e.clone();fat.native.safari.count=2;fat.native.safari.cpus[1]=INTEL;fat.safari.native=fat.native.safari.clone();fat.safari.architectures.push(Architecture::Intel64);
    assert!(!u.compatible(&fat));assert!(admit_safari(&fat,facts(&fat)).is_ok());
}
#[test]fn safari_build_observation_binds_both_captures_without_agent_or_source_authority(){
    let e=expected();let u=unsigned(&e);let observation=admit_safari_build(&e,&u,facts(&e)).unwrap();assert!(observation.matches(&e,&u));assert!(observation.signed().matches(&e));assert_eq!(observation.unsigned(),&u);
    let mut changed=u.clone();changed.executable=part(u.executable.bytes(),44);assert!(!observation.matches(&e,&changed));
    let mut changed=e.clone();changed.native.seal=part(e.native.seal.bytes(),45);assert!(!observation.matches(&changed,&u));
    let mut bad=facts(&e);bad.slices[0].flags=0;assert!(admit_safari_build(&e,&u,bad).is_err());
}
#[test]fn safari_build_refuses_path_aliases_role_swaps_and_portable_signature_claims(){
    let e=expected();let u=unsigned(&e);let a=Path::new("/unsigned/Milvago Safari.appex");let b=Path::new("/signed/Milvago Safari.appex");
    assert_eq!(inspect_safari_bundle_build(&e,&u,a,a).err(),Some(Error::Expected));
    for bad in ["/unsigned/Milvago Review.app","/unsigned/milvago-agent","relative/Milvago Safari.appex","/unsigned/../Milvago Safari.appex"]{assert_eq!(inspect_safari_bundle_build(&e,&u,Path::new(bad),b).err(),Some(Error::Expected));assert_eq!(inspect_safari_bundle_build(&e,&u,a,Path::new(bad)).err(),Some(Error::Expected));}
    #[cfg(not(target_os="macos"))]assert_eq!(inspect_safari_bundle_build(&e,&u,a,b).err(),Some(Error::Unavailable));
}

struct DeltaFixture{root:std::path::PathBuf,input:[std::fs::File;2+SAFARI_RESOURCE_COUNT],output:[std::fs::File;2+SAFARI_RESOURCE_COUNT],before:ExpectedUnsignedSafariBundle,after:NativeSafariExpected}
impl DeltaFixture{
    fn new(cpu:u32)->Self{
        use std::{io::Write,os::unix::fs::OpenOptionsExt};
        static NEXT:std::sync::atomic::AtomicU64=std::sync::atomic::AtomicU64::new(0);
        let tmp=std::path::PathBuf::from(std::env::var("TMPDIR").unwrap());let scratch=std::path::PathBuf::from(std::env::var("MILVAGO_IDENTITY_TEST_SCRATCH").unwrap());assert!(scratch.is_absolute()&&scratch.file_name()==Some(std::ffi::OsStr::new("scratch"))&&tmp.starts_with(scratch));
        let root=tmp.join(format!("safari-delta-{}-{}",std::process::id(),NEXT.fetch_add(1,std::sync::atomic::Ordering::Relaxed)));std::fs::create_dir(&root).unwrap();
        // Allocation bytes are structural fixtures, never real code signatures.
        let(raw,signed)=crate::correspondence::tests::fixture(cpu,8192);let mut after=expected().native;after.safari.cpus[0]=cpu;after.safari.bytes=signed.len()as u64;
        let before=ExpectedUnsignedSafariBundle::new(part(raw.len()as u64,42),after.info.clone(),after.resources.clone()).unwrap();
        let make=|tree:&str|std::array::from_fn(|i|{let mut file=std::fs::OpenOptions::new().read(true).write(true).create_new(true).mode(0o600).open(root.join(format!("{tree}-{i}"))).unwrap();let size=if i==0{before.info.bytes()}else if i==1{before.executable.bytes()}else{before.resources[i-2].bytes()};let data=if i==1{if tree=="input"{raw.clone()}else{signed.clone()}}else{vec![0x30+i as u8;size as usize]};file.write_all(&data).unwrap();file});
        let input=make("input");let output=make("output");Self{root,input,output,before,after}
    }
    fn descriptors(&self)->([i32;2+SAFARI_RESOURCE_COUNT],[i32;2+SAFARI_RESOURCE_COUNT]){use std::os::fd::AsRawFd;(self.input.each_ref().map(AsRawFd::as_raw_fd),self.output.each_ref().map(AsRawFd::as_raw_fd))}
    fn compare(&self)->bool{let(a,b)=self.descriptors();self.compare_fds(&a,&b)}
    fn compare_fds(&self,a:&[i32;2+SAFARI_RESOURCE_COUNT],b:&[i32;2+SAFARI_RESOURCE_COUNT])->bool{unsafe extern "C"{fn mlv_safari_bundle_delta(input:*const i32,output:*const i32,before:*const ExpectedUnsignedSafariBundle,after:*const NativeSafariExpected)->i32;}unsafe{mlv_safari_bundle_delta(a.as_ptr(),b.as_ptr(),&self.before,&self.after)==1}}
}
impl Drop for DeltaFixture{fn drop(&mut self){std::fs::remove_dir_all(&self.root).unwrap();}}
#[test]fn safari_delta_accepts_every_independent_prepared_payloads(){for cpu in [ARM,INTEL]{let f=DeltaFixture::new(cpu);assert!(f.compare());}}
#[test]fn safari_delta_refuses_each_resource_and_code_change_on_either_side(){
    use std::os::unix::fs::FileExt;
    for cpu in [ARM,INTEL]{let f=DeltaFixture::new(cpu);assert!(f.compare());for side in [&f.input,&f.output]{for i in 0..2+SAFARI_RESOURCE_COUNT{let at=if i==1{512}else{0};let mut byte=[0];side[i].read_exact_at(&mut byte,at).unwrap();side[i].write_all_at(&[byte[0]^1],at).unwrap();assert!(!f.compare(),"payload {i}");side[i].write_all_at(&byte,at).unwrap();assert!(f.compare());}}}
}
#[test]fn safari_delta_refuses_cross_aliases_missing_fds_and_changed_expected_parts(){
    let mut f=DeltaFixture::new(ARM);assert!(f.compare());let(a,b)=f.descriptors();
    for i in 0..2+SAFARI_RESOURCE_COUNT{let mut alias=b;alias[i]=a[i];assert!(!f.compare_fds(&a,&alias));let mut missing=a;missing[i] = -1;assert!(!f.compare_fds(&missing,&b));}
    let original=f.before.clone();for i in 0..1+SAFARI_RESOURCE_COUNT{let target=if i==0{&mut f.before.info}else{&mut f.before.resources[i-1]};*target=part(target.bytes(),46);assert!(!f.compare());f.before=original.clone();}
    let original=f.after.clone();for which in 0..3{f.after=original.clone();match which{0=>f.after.safari.profile=4,1=>f.after.safari.count=2,_=>f.after.safari.cpus[0]=0};assert!(!f.compare());}f.after=original;assert!(f.compare());
    f.output[1+SAFARI_RESOURCE_COUNT].set_len(99).unwrap();assert!(!f.compare());
}
#[test]fn safari_delta_refuses_a_preexisting_signature_in_the_unsigned_capture(){
    use std::os::unix::fs::FileExt;
    for cpu in [ARM,INTEL]{let f=DeltaFixture::new(cpu);assert!(f.compare());let raw=std::fs::read(f.root.join("input-1")).unwrap();
        let count=u32::from_le_bytes(raw[16..20].try_into().unwrap());let size=u32::from_le_bytes(raw[20..24].try_into().unwrap());
        let end=32+size as usize;assert!(raw[end..end+32].iter().all(|b|*b==0));let signed=std::fs::read(f.root.join("output-1")).unwrap();
        for(file,n)in[(&f.input[1],count+1),(&f.output[1],count+2)]{file.write_all_at(&n.to_le_bytes(),16).unwrap();file.write_all_at(&(size+if n==count+1{16}else{32}).to_le_bytes(),20).unwrap();}
        f.output[1].write_all_at(&signed[end..end+16],(end+16)as u64).unwrap();
        let benign=[0x26u32,16,0,0].into_iter().flat_map(u32::to_le_bytes).collect::<Vec<_>>();
        for file in [&f.input[1],&f.output[1]]{file.write_all_at(&benign,end as u64).unwrap();}assert!(f.compare());
        for file in [&f.input[1],&f.output[1]]{file.write_all_at(&0x1du32.to_le_bytes(),end as u64).unwrap();}assert!(!f.compare());
        for file in [&f.input[1],&f.output[1]]{file.write_all_at(&0x26u32.to_le_bytes(),end as u64).unwrap();}assert!(f.compare());
    }
}
