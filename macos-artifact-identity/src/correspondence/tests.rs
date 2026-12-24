use super::*;

fn put32(bytes:&mut[u8],at:usize,value:u32){bytes[at..at+4].copy_from_slice(&value.to_le_bytes());}
fn put64(bytes:&mut[u8],at:usize,value:u64){bytes[at..at+8].copy_from_slice(&value.to_le_bytes());}
const LINK:usize=184;
const COMMAND_END:usize=256;
pub(crate) fn fixture(cpu:u32,size:usize)->(Vec<u8>,Vec<u8>){
    let page=if cpu==ARM{16384}else{4096};let mut before=vec![0;size];
    for(index,value)in[0xfeedfacfu32,cpu,if cpu==ARM{0}else{0x80000003},2,2,224,0x200085,0].into_iter().enumerate(){put32(&mut before,index*4,value);}
    put32(&mut before,32,0x19);put32(&mut before,36,152);before[40..46].copy_from_slice(b"__TEXT");
    put64(&mut before,56,0x100000000);put64(&mut before,64,page as u64);put64(&mut before,80,4096);
    put32(&mut before,88,5);put32(&mut before,92,5);put32(&mut before,96,1);
    before[104..110].copy_from_slice(b"__text");before[120..126].copy_from_slice(b"__TEXT");put64(&mut before,136,0x100000200);put64(&mut before,144,256);put32(&mut before,152,512);put32(&mut before,168,0x80000400);
    put32(&mut before,LINK,0x19);put32(&mut before,LINK+4,72);before[LINK+8..LINK+18].copy_from_slice(b"__LINKEDIT");
    put64(&mut before,LINK+24,0x100000000+page as u64);put64(&mut before,LINK+32,((size-4096+page-1)&!(page-1))as u64);
    put64(&mut before,LINK+40,4096);put64(&mut before,LINK+48,(size-4096)as u64);put32(&mut before,LINK+56,1);put32(&mut before,LINK+60,1);
    before[512..768].fill(0xab);before[4096..].fill(0xcd);
    let offset=(size+15)&!15;let mut after=before.clone();after.resize(offset+256,0);after[offset..].fill(7);
    put32(&mut after,16,3);put32(&mut after,20,240);put32(&mut after,COMMAND_END,0x1d);put32(&mut after,COMMAND_END+4,16);put32(&mut after,COMMAND_END+8,offset as u32);let total=after.len();put32(&mut after,COMMAND_END+12,256);
    let new=(total-4096+16383)&!16383;put64(&mut after,LINK+32,new as u64);put64(&mut after,LINK+48,(total-4096)as u64);
    (before,after)
}
fn delta(before:&[u8],after:&[u8],cpu:u32)->bool{
    unsafe extern "C"{fn mlv_identity_signing_delta(input:i32,output:i32,cpu:u32,before:u64,after:u64)->i32;}
    let architecture=if cpu==ARM{Architecture::Arm64}else{Architecture::Intel64};
    crate::tests::with_fixture(before,&[architecture],|input,_|crate::tests::with_fixture(after,&[architecture],|output,_|unsafe{mlv_identity_signing_delta(input,output,cpu,before.len()as u64,after.len()as u64)}==1))
}
#[test]
fn signing_delta_accepts_only_bounded_thin_allocation_changes_for_both_cpus(){
    for cpu in [ARM,INTEL]{for size in [8192,8195,20472]{let(a,b)=fixture(cpu,size);assert!(delta(&a,&b,cpu));
        // Actual LLD output leaves this last segment's VM extent unrounded.
        let mut first=a.clone();let mut second=b.clone();
        let unrounded=first.len()-4096;put64(&mut first,LINK+32,unrounded as u64);let vm=(second.len()-4096+16383)&!16383;put64(&mut second,LINK+32,vm as u64);assert!(delta(&first,&second,cpu));
    }}
}
#[test]
fn signing_delta_uses_security_library_16k_extent_for_both_cpus(){
    // Security's internal allocator differs from the old cctools helper.
    // Retain a size where 4 KiB and 16 KiB produce different extents.
    for cpu in [ARM,INTEL]{for old in [8195u64,12288,16384,32768]{
        let(mut before,mut after)=fixture(cpu,12291);
        put64(&mut before,LINK+32,old);put64(&mut after,LINK+32,16384);
        assert!(delta(&before,&after,cpu));
        for wrong in [8464,12288,16383,16385,32768]{
            let mut changed=after.clone();put64(&mut changed,LINK+32,wrong);
            assert!(!delta(&before,&changed,cpu));
        }
        let mut changed=after.clone();changed[512]^=1;assert!(!delta(&before,&changed,cpu));
        let mut changed=after.clone();put64(&mut changed,LINK+24,0x100008000);assert!(!delta(&before,&changed,cpu));
    }}
}
#[test]
fn signing_delta_compares_code_metadata_headers_and_all_other_original_bytes(){
    let(a,b)=fixture(ARM,8195);
    for at in [0,4,8,12,24,28,32,36,40,56,72,88,92,104,120,136,144,152,168,184,188,192,208,224,240,244,248,252,272,511,512,767,768,4095,4096,8194]{let mut changed=b.clone();changed[at]^=1;assert!(!delta(&a,&changed,ARM),"offset={at}");}
}
#[test]
fn signing_delta_refuses_command_overflows_duplicates_and_unsigned_signatures(){
    let(a,b)=fixture(ARM,8195);
    for(at,value)in[(16,0u32),(16,256),(20,0),(20,65536),(32,0x1d),(36,0),(36,u32::MAX),(LINK,0x1d)]{let mut changed=a.clone();put32(&mut changed,at,value);assert!(!delta(&changed,&b,ARM));}
    for(at,value)in[(16,2u32),(16,4),(20,224),(20,256),(COMMAND_END,0x19),(COMMAND_END+4,8)]{let mut changed=b.clone();put32(&mut changed,at,value);assert!(!delta(&a,&changed,ARM));}
}
#[test]
fn signing_delta_refuses_linkedit_relocation_permissions_sections_and_vm_slack(){
    let(a,b)=fixture(ARM,8195);
    for(at,value)in[(LINK+32,0u64),(LINK+40,4097),(LINK+48,4098)]{let mut changed=a.clone();put64(&mut changed,at,value);assert!(!delta(&changed,&b,ARM));}
    for(at,value)in[(LINK+56,5u32),(LINK+60,5),(LINK+64,1),(LINK+68,1)]{let mut first=a.clone();let mut second=b.clone();put32(&mut first,at,value);put32(&mut second,at,value);assert!(!delta(&first,&second,ARM));}
    for(at,value)in[(LINK+32,32768u64),(LINK+48,1234)]{let mut changed=b.clone();put64(&mut changed,at,value);assert!(!delta(&a,&changed,ARM));}
}
#[test]
fn signing_delta_refuses_nonzero_padding_overlapped_sections_and_trailing_bytes(){
    let(a,b)=fixture(ARM,8195);
    let mut changed=a.clone();changed[COMMAND_END]=1;assert!(!delta(&changed,&b,ARM));
    let mut changed=b.clone();changed[a.len()]=1;assert!(!delta(&a,&changed,ARM));
    let mut first=a.clone();let mut second=b.clone();put32(&mut first,152,COMMAND_END as u32);put32(&mut second,152,COMMAND_END as u32);assert!(!delta(&first,&second,ARM));
    for(at,value)in[(COMMAND_END+8,8195u32),(COMMAND_END+8,8209),(COMMAND_END+12,255),(COMMAND_END+12,0),(COMMAND_END+12,u32::MAX)]{let mut changed=b.clone();put32(&mut changed,at,value);assert!(!delta(&a,&changed,ARM));}
    let mut changed=b.clone();changed.push(0);assert!(!delta(&a,&changed,ARM));
}
#[test]
fn signing_delta_rejects_fat_foreign_truncated_and_preexisting_signature_inputs(){
    let(a,b)=fixture(ARM,8195);assert!(!delta(&a,&b,INTEL));assert!(!delta(&a,&a,ARM));
    for size in [0,31,63,256,8194]{assert!(!delta(&a[..size],&b,ARM));}
    for magic in [0xcafebabeu32,0xcafebabf,0xfeedface]{let mut changed=a.clone();put32(&mut changed,0,magic);assert!(!delta(&changed,&b,ARM));}
    assert!(!delta(&b,&b,ARM));
}
#[test]
fn expected_unsigned_capture_types_and_abi_are_bounded(){
    assert_eq!(size_of::<ExpectedUnsignedAgent>(),40);
    for size in [0,63,LIMIT+1,u64::MAX]{assert_eq!(ExpectedUnsignedAgent::new(size,&"11".repeat(32)).err(),Some(Error::Expected));}
    for digest in ["0".repeat(64),"AB".repeat(32),"image".into()]{assert!(ExpectedUnsignedAgent::new(128,&digest).is_err());}
    let input=ExpectedUnsignedAgent::new(128,&"11".repeat(32)).unwrap();assert_eq!(input.bytes(),128);assert_eq!(input.sha256(),&[0x11;32]);
}
#[test]
fn build_observations_bind_both_captures_and_cannot_be_created_by_portable_inspection(){
    let e=ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),"fixture-agent",true,&[Architecture::Arm64],4096,&"22".repeat(32)).unwrap();
    let input=ExpectedUnsignedAgent::new(128,&"33".repeat(32)).unwrap();
    let mut facts=NativeObservation{bytes:4096,sha256:[0x22;32],count:1,..Default::default()};facts.slices[0]=NativeSlice{cpu:ARM,algorithm:2,flags:RUNTIME,cdhash:[1;20]};
    // Private unit-only facts cannot cross the real public native boundary.
    let observation=SignedAgentBuildObservation{signed:admit(&e,facts).unwrap(),unsigned:input.clone()};assert!(observation.matches(&e,&input));
    assert!(!observation.matches(&e,&ExpectedUnsignedAgent::new(129,&"33".repeat(32)).unwrap()));assert!(!observation.matches(&e,&ExpectedUnsignedAgent::new(128,&"44".repeat(32)).unwrap()));
    let same=ExpectedUnsignedAgent::new(4096,&"33".repeat(32)).unwrap();assert_eq!(inspect_build(&e,&same,Path::new("/a/fixture-agent"),Path::new("/b/fixture-agent")).err(),Some(Error::Expected));
    assert_eq!(inspect_build(&e,&input,Path::new("/a/../fixture-agent"),Path::new("/b/fixture-agent")).err(),Some(Error::Expected));
    #[cfg(not(target_os="macos"))]assert_eq!(inspect_build(&e,&input,Path::new("/a/fixture-agent"),Path::new("/b/fixture-agent")).err(),Some(Error::Unavailable));
}

#[repr(C)]
struct BundlePart{bytes:u64,sha256:[u8;32]}
#[repr(C)]
struct BundleInput{info:BundlePart,review:BundlePart,verifier:BundlePart}
#[repr(C)]
struct BundleSigned{review:NativeExpected,verifier:NativeExpected,info:BundlePart,seal:BundlePart}
fn bundle_delta(before:(&[u8],&[u8]),after:(&[u8],&[u8]),info:(&[u8],&[u8]),cpu:u32,alias:bool)->bool{
    unsafe extern "C"{fn mlv_review_bundle_delta(input:*const i32,output:*const i32,before:*const BundleInput,after:*const BundleSigned)->i32;}
    let arch=if cpu==ARM{Architecture::Arm64}else{Architecture::Intel64};
    let file=|bytes:usize|BundlePart{bytes:bytes as u64,sha256:[4;32]};
    let input=BundleInput{info:file(info.0.len()),review:file(before.0.len()),verifier:file(before.1.len())};
    let mut expected=ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),"fixture",false,&[arch],after.0.len()as u64,&"22".repeat(32)).unwrap().native;
    let mut verifier=expected.clone();verifier.bytes=after.1.len()as u64;expected.profile=3;verifier.profile=2;
    let signed=BundleSigned{review:expected,verifier,info:file(info.0.len()),seal:file(1)};
    crate::tests::with_fixture(info.0,&[arch],|i0,_|crate::tests::with_fixture(before.0,&[arch],|i1,_|crate::tests::with_fixture(before.1,&[arch],|i2,_|
    crate::tests::with_fixture(info.1,&[arch],|o0,_|crate::tests::with_fixture(after.0,&[arch],|o1,_|crate::tests::with_fixture(after.1,&[arch],|o2,_|
        unsafe{mlv_review_bundle_delta([i0,i1,i2].as_ptr(),[if alias{i0}else{o0},o1,o2].as_ptr(),&input,&signed)}==1))))))
}
#[test]fn review_bundle_delta_accepts_two_independent_allocation_changes(){
    for cpu in [ARM,INTEL]{let(a,b)=fixture(cpu,8195);let(mut c,mut d)=fixture(cpu,8192);c[600]=0xbc;d[600]=0xbc;
        assert!(bundle_delta((&a,&c),(&b,&d),(b"bounded info",b"bounded info"),cpu,false));}
}
#[test]fn review_bundle_delta_rejects_either_code_change_info_change_or_role_swap(){
    let(a,b)=fixture(ARM,8195);let(mut c,mut d)=fixture(ARM,8192);c[600]=0xbc;d[600]=0xbc;
    let mut changed=b.clone();changed[601]^=1;assert!(!bundle_delta((&a,&c),(&changed,&d),(b"same info",b"same info"),ARM,false));
    let mut changed=d.clone();changed[601]^=1;assert!(!bundle_delta((&a,&c),(&b,&changed),(b"same info",b"same info"),ARM,false));
    assert!(!bundle_delta((&a,&c),(&b,&d),(b"same info",b"evil info"),ARM,false));
    assert!(!bundle_delta((&a,&c),(&d,&b),(b"same info",b"same info"),ARM,false));
}
#[test]fn review_bundle_delta_refuses_aliased_capture_files(){
    let(a,b)=fixture(ARM,8195);let(c,d)=fixture(ARM,8192);
    assert!(!bundle_delta((&a,&c),(&b,&d),(b"same info",b"same info"),ARM,true));
}
