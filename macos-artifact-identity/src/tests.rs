use super::*;

fn expected(arches:&[Architecture])->ExpectedAgent{
    ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),"fixture-agent",true,arches,4096,&"22".repeat(32)).unwrap()
}
pub(super) fn facts(expected:&ExpectedAgent)->NativeObservation{
    let mut value=NativeObservation{bytes:expected.native.bytes,sha256:expected.native.sha256,count:expected.native.count,..Default::default()};
    for(index,architecture)in expected.architectures.iter().enumerate(){value.slices[index]=NativeSlice{cpu:architecture.cpu(),algorithm:2,flags:RUNTIME,cdhash:[index as u8+1;20]};}
    value
}
#[test]
fn expected_versions_names_digests_and_architectures_are_closed(){
    for version in ["","1","1.2","01.2.3","1.02.3","1.2.3-beta","1.2.65536","1.2.3/other"]{
        assert!(ExpectedAgent::new(Edition::Community,"AAAAAAAAAA",version,&"11".repeat(32),"fixture-agent",true,&[Architecture::Arm64],4096,&"22".repeat(32)).is_err());
    }
    for binary in ["","../agent","Image","agent;command","agent\n","agent.exe"]{
        assert!(ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","1.2.3",&"11".repeat(32),binary,true,&[Architecture::Arm64],4096,&"22".repeat(32)).is_err());
    }
    for digest in ["00".repeat(32),"FF".repeat(32),"../other".into(),"image".into()]{assert!(hex32(&digest).is_err());}
    for arches in [vec![],vec![Architecture::Arm64,Architecture::Arm64],vec![Architecture::Arm64,Architecture::Intel64,Architecture::Arm64]]{
        assert!(ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","1.2.3",&"11".repeat(32),"fixture-agent",true,&arches,4096,&"22".repeat(32)).is_err());
    }
    assert!(Architecture::parse("arm64e").is_err());assert!(Architecture::parse("x86_64-unknown-linux-gnu").is_err());
}
#[test]
fn expected_team_size_and_proxy_inputs_cannot_overflow_native_fields(){
    for team in ["","aaaaaaaaaa","AAAA\" or x","A".repeat(11).as_str()]{assert!(ExpectedAgent::new(Edition::Community,team,"1.2.3",&"11".repeat(32),"fixture-agent",false,&[Architecture::Intel64],4096,&"22".repeat(32)).is_err());}
    for size in [0,32,LIMIT+1,u64::MAX]{assert!(ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","1.2.3",&"11".repeat(32),"fixture-agent",false,&[Architecture::Intel64],size,&"22".repeat(32)).is_err());}
    let e=expected(&[Architecture::Intel64,Architecture::Arm64]);assert_eq!(e.native.cpus,[ARM,INTEL]);assert_eq!(e.native.profile,1);
}
#[test]
fn native_abi_matches_c_compiler_layout(){
    unsafe extern "C"{fn mlv_identity_expected_size()->usize;fn mlv_identity_expected_bytes_offset()->usize;fn mlv_identity_observation_size()->usize;}
    assert_eq!(unsafe{mlv_identity_expected_size()},size_of::<NativeExpected>());
    assert_eq!(unsafe{mlv_identity_expected_bytes_offset()},std::mem::offset_of!(NativeExpected,bytes));
    assert_eq!(unsafe{mlv_identity_observation_size()},size_of::<NativeObservation>());
}
#[test]
fn private_policy_fixtures_are_per_architecture_not_digest_algorithm(){
    // Unit-only synthetic facts exercise policy, never the real native verifier.
    let e=expected(&[Architecture::Arm64,Architecture::Intel64]);let mut value=facts(&e);value.slices[1].algorithm=4;
    let observation=admit(&e,value).unwrap();assert_eq!(observation.architectures().len(),2);
    assert_eq!(observation.architectures()[0].architecture(),Architecture::Arm64);
    assert_eq!(observation.architectures()[1].digest_algorithm(),4);
    assert_eq!(observation.architectures()[1].cdhash().len(),20);
}
#[test]
fn policy_refuses_swapped_duplicate_missing_and_unknown_architectures(){
    let e=expected(&[Architecture::Arm64,Architecture::Intel64]);
    let mut missing=facts(&e);missing.count=1;assert_eq!(admit(&e,missing).err(),Some(Error::Snapshot));
    let mut swapped=facts(&e);swapped.slices.swap(0,1);assert_eq!(admit(&e,swapped).err(),Some(Error::Architecture));
    let mut duplicate=facts(&e);duplicate.slices[1].cpu=ARM;assert_eq!(admit(&e,duplicate).err(),Some(Error::Architecture));
    let mut unknown=facts(&e);unknown.slices[1].cpu=0;assert_eq!(admit(&e,unknown).err(),Some(Error::Architecture));
}
#[test]
fn policy_refuses_wrong_snapshot_unsigned_weak_or_unhardened_facts(){
    let e=expected(&[Architecture::Arm64]);
    let mut value=facts(&e);value.bytes+=1;assert_eq!(admit(&e,value).err(),Some(Error::Snapshot));
    let mut value=facts(&e);value.sha256=[7;32];assert_eq!(admit(&e,value).err(),Some(Error::Snapshot));
    for flags in [0,2,RUNTIME|2]{let mut value=facts(&e);value.slices[0].flags=flags;assert_eq!(admit(&e,value).err(),Some(Error::Signature));}
    for algorithm in [0,1,3,5,u32::MAX]{let mut value=facts(&e);value.slices[0].algorithm=algorithm;assert_eq!(admit(&e,value).err(),Some(Error::Signature));}
    let mut value=facts(&e);value.slices[0].cdhash=[0;20];assert_eq!(admit(&e,value).err(),Some(Error::Signature));
}
#[test]
fn observation_cannot_be_rebound_to_another_release_team_or_source(){
    let e=expected(&[Architecture::Arm64]);let observation=admit(&e,facts(&e)).unwrap();assert!(observation.matches(&e));
    for(team,release,source,proxy)in[("BBBBBBBBBB","9.99.1","11".repeat(32),true),("AAAAAAAAAA","9.99.2","11".repeat(32),true),("AAAAAAAAAA","9.99.1","33".repeat(32),true),("AAAAAAAAAA","9.99.1","11".repeat(32),false)]{
        let other=ExpectedAgent::new(Edition::Community,team,release,&source,"fixture-agent",proxy,&[Architecture::Arm64],4096,&"22".repeat(32)).unwrap();assert!(!observation.matches(&other));
    }
}
#[test]
fn public_path_inputs_refuse_images_aliases_controls_and_unbounded_names(){
    let e=expected(&[Architecture::Arm64]);
    for value in ["relative/agent","/../agent","/a/./agent","/a//agent","/a/agent\n","/a/agent\0"]{assert_eq!(inspect(&e,Path::new(value)).err(),Some(Error::Expected));}
    assert_eq!(inspect(&e,Path::new(&format!("/{}","a".repeat(1024)))).err(),Some(Error::Expected));
}
#[cfg(not(target_os="macos"))]
#[test]
fn no_portable_backend_or_claimed_profile_can_manufacture_native_observation(){
    let e=expected(&[Architecture::Arm64]);assert_eq!(inspect(&e,Path::new("/fixture/fixture-agent")).err(),Some(Error::Unavailable));
}

fn thin(cpu:u32)->Vec<u8>{
    let mut bytes=vec![0;4096];
    for(index,value)in [0xfeedfacfu32,cpu,if cpu==ARM{0}else{3},2,1,8,0,0].into_iter().enumerate(){bytes[index*4..index*4+4].copy_from_slice(&value.to_le_bytes());}bytes
}
fn fat(wide:bool)->Vec<u8>{
    let mut bytes=vec![0;12288];bytes[..4].copy_from_slice(&(if wide{0xcafebabfu32}else{0xcafebabe}).to_be_bytes());bytes[4..8].copy_from_slice(&2u32.to_be_bytes());
    for(index,cpu)in [ARM,INTEL].into_iter().enumerate(){
        let offset=4096*(index+1);let start=8+index*if wide{32}else{20};
        bytes[start..start+4].copy_from_slice(&cpu.to_be_bytes());bytes[start+4..start+8].copy_from_slice(&(if cpu==ARM{0u32}else{3}).to_be_bytes());
        if wide{bytes[start+8..start+16].copy_from_slice(&(offset as u64).to_be_bytes());bytes[start+16..start+24].copy_from_slice(&4096u64.to_be_bytes());bytes[start+24..start+28].copy_from_slice(&12u32.to_be_bytes());}
        else{bytes[start+8..start+12].copy_from_slice(&(offset as u32).to_be_bytes());bytes[start+12..start+16].copy_from_slice(&4096u32.to_be_bytes());bytes[start+16..start+20].copy_from_slice(&12u32.to_be_bytes());}
        bytes[offset..offset+4096].copy_from_slice(&thin(cpu));
    }bytes
}
pub(super) fn with_fixture<T>(bytes:&[u8],arches:&[Architecture],inspect:impl FnOnce(i32,&NativeExpected)->T)->T{
    use std::{io::Write,os::fd::AsRawFd,os::unix::fs::OpenOptionsExt,sync::atomic::{AtomicU64,Ordering}};
    static NEXT:AtomicU64=AtomicU64::new(0);
    let directory=std::env::var("TMPDIR").expect("sandbox TMPDIR required");
    let scratch=std::env::var("MILVAGO_IDENTITY_TEST_SCRATCH").expect("assigned sandbox scratch required");
    let temporary=std::path::Path::new(&directory);let assigned=std::path::Path::new(&scratch);
    assert!(temporary.is_absolute()&&assigned.is_absolute()&&assigned.file_name()==Some(std::ffi::OsStr::new("scratch"))&&temporary.starts_with(assigned));
    assert!(!temporary.components().any(|part|matches!(part,std::path::Component::ParentDir|std::path::Component::CurDir)));
    let path=std::path::PathBuf::from(directory).join(format!("identity-macho-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
    let mut file=std::fs::OpenOptions::new().create_new(true).read(true).write(true).mode(0o600).open(&path).unwrap();file.write_all(bytes).unwrap();
    let mut e=expected(arches);e.native.bytes=bytes.len()as u64;
    let result=inspect(file.as_raw_fd(),&e.native);drop(file);std::fs::remove_file(path).unwrap();result
}
fn architecture_fixture(bytes:&[u8],arches:&[Architecture])->bool{
    unsafe extern "C"{fn mlv_identity_architectures(fd:i32,expected:*const NativeExpected)->i32;}
    with_fixture(bytes,arches,|fd,expected|unsafe{mlv_identity_architectures(fd,expected)}==1)
}
#[test]
fn real_c_parser_accepts_exact_thin_and_fat_architecture_sets(){
    for architecture in [Architecture::Arm64,Architecture::Intel64]{assert!(architecture_fixture(&thin(architecture.cpu()),&[architecture]));}
    for wide in [false,true]{assert!(architecture_fixture(&fat(wide),&[Architecture::Arm64,Architecture::Intel64]));}
    let mut intel=thin(INTEL);intel[8..12].copy_from_slice(&0x80000003u32.to_le_bytes());assert!(architecture_fixture(&intel,&[Architecture::Intel64]));
    for wide in [false,true]{let mut bytes=fat(wide);let entry=8+if wide{32}else{20};bytes[entry+4..entry+8].copy_from_slice(&0x80000003u32.to_be_bytes());bytes[8192+8..8192+12].copy_from_slice(&0x80000003u32.to_le_bytes());assert!(architecture_fixture(&bytes,&[Architecture::Arm64,Architecture::Intel64]));}
}
#[test]
fn real_c_parser_refuses_wrong_thin_headers_subtypes_and_missing_slices(){
    for(offset,value)in[(0,0xfeedfaceu32),(4,INTEL),(8,2),(12,6)]{let mut bytes=thin(ARM);bytes[offset..offset+4].copy_from_slice(&value.to_le_bytes());assert!(!architecture_fixture(&bytes,&[Architecture::Arm64]));}
    assert!(!architecture_fixture(&thin(ARM),&[Architecture::Arm64,Architecture::Intel64]));
    assert!(!architecture_fixture(&fat(false),&[Architecture::Arm64]));
    for subtype in [0u32,2,8,0x40000003,0xc0000003]{let mut bytes=thin(INTEL);bytes[8..12].copy_from_slice(&subtype.to_le_bytes());assert!(!architecture_fixture(&bytes,&[Architecture::Intel64]));}
}
#[test]
fn real_c_parser_refuses_duplicate_overlapping_overflowed_and_foreign_slices(){
    for wide in [false,true]{
        let stride=if wide{32}else{20};
        for change in 0..7{
            let mut bytes=fat(wide);let start=8+stride;
            match change{
                0=>bytes[start..start+4].copy_from_slice(&ARM.to_be_bytes()),
                1=>bytes[start..start+4].copy_from_slice(&0u32.to_be_bytes()),
                2=>if wide{bytes[8+16..8+24].copy_from_slice(&8192u64.to_be_bytes())}else{bytes[8+12..8+16].copy_from_slice(&8192u32.to_be_bytes())},
                3=>if wide{bytes[start+16..start+24].copy_from_slice(&u64::MAX.to_be_bytes())}else{bytes[start+12..start+16].copy_from_slice(&u32::MAX.to_be_bytes())},
                4=>bytes[start+if wide{24}else{16}..start+if wide{28}else{20}].copy_from_slice(&31u32.to_be_bytes()),
                5=>bytes[8196..8200].copy_from_slice(&ARM.to_le_bytes()),
                _=>bytes[4..8].copy_from_slice(&3u32.to_be_bytes()),
            }
            assert!(!architecture_fixture(&bytes,&[Architecture::Arm64,Architecture::Intel64]),"wide={wide}, mutation={change}");
        }
    }
    let mut bytes=fat(true);bytes[8+28..8+32].copy_from_slice(&1u32.to_be_bytes());assert!(!architecture_fixture(&bytes,&[Architecture::Arm64,Architecture::Intel64]));
}

#[repr(C)]
#[derive(Clone,Copy,Default)]
struct Directory{offset:u64,bytes:u32,algorithm:u32,flags:u32,hash_size:u32}
#[repr(C)]
#[derive(Default)]
struct Signature{cms_offset:u64,cms_bytes:u32,count:u32,directories:[Directory;4]}
fn signature_fixture(bytes:&[u8],arches:&[Architecture],cpu:u32)->Option<Signature>{
    unsafe extern "C"{fn mlv_identity_signature(fd:i32,expected:*const NativeExpected,cpu:u32,output:*mut Signature)->i32;}
    with_fixture(bytes,arches,|fd,expected|{let mut output=Signature::default();if unsafe{mlv_identity_signature(fd,expected,cpu,&mut output)}==1{Some(output)}else{assert_eq!(output.count,0);assert_eq!(output.cms_bytes,0);None}})
}
fn signed_shape(cpu:u32,cms_bytes:usize)->Vec<u8>{
    // Deliberately fake cryptographic contents: this exercises only the real C
    // geometry parser. Security.framework must still reject these as signatures.
    let length=80+cms_bytes;let allocation=(length+15)&!15;let mut bytes=vec![0;256+allocation];bytes[..32].copy_from_slice(&thin(cpu)[..32]);
    bytes[20..24].copy_from_slice(&16u32.to_le_bytes());
    for(index,value)in[0x1du32,16,256,allocation as u32].into_iter().enumerate(){bytes[32+index*4..36+index*4].copy_from_slice(&value.to_le_bytes());}
    let blob=&mut bytes[256..];
    for(index,value)in[0xfade0cc0u32,length as u32,2,0,28,0x10000,72].into_iter().enumerate(){blob[index*4..index*4+4].copy_from_slice(&value.to_be_bytes());}
    for(index,value)in[0xfade0c02u32,44,0x20400,RUNTIME].into_iter().enumerate(){blob[28+index*4..32+index*4].copy_from_slice(&value.to_be_bytes());}
    blob[28+36]=32;blob[28+37]=2;blob[72..76].copy_from_slice(&0xfade0b01u32.to_be_bytes());blob[76..80].copy_from_slice(&(8+cms_bytes as u32).to_be_bytes());blob[80..80+cms_bytes].fill(7);bytes
}
#[test]
fn embedded_signature_shape_is_required_per_slice_and_offsets_are_absolute(){
    assert!(signature_fixture(&thin(ARM),&[Architecture::Arm64],ARM).is_none());
    let bytes=signed_shape(ARM,3);let shape=signature_fixture(&bytes,&[Architecture::Arm64],ARM).unwrap();
    assert_eq!((shape.cms_offset,shape.cms_bytes,shape.count),(336,3,1));assert_eq!((shape.directories[0].offset,shape.directories[0].algorithm,shape.directories[0].flags),(284,2,RUNTIME));
    for wide in [false,true]{let mut bytes=fat(wide);for(index,cpu)in[ARM,INTEL].into_iter().enumerate(){let shape=signed_shape(cpu,3);bytes[4096*(index+1)..4096*(index+1)+shape.len()].copy_from_slice(&shape);}
        assert_eq!(signature_fixture(&bytes,&[Architecture::Arm64,Architecture::Intel64],INTEL).unwrap().cms_offset,8192+336);
    }
}
#[test]
fn embedded_signature_parser_refuses_load_commands_bounds_and_duplicate_slots(){
    let original=signed_shape(ARM,3);
    for(offset,value,big)in[(32,0x1bu32,false),(36,0,false),(40,32,false),(44,u32::MAX,false),(256,0,false),(260,97,true),(264,33,true),(272,0,true),(256+28+4,43,true),(256+28+4,55,true),(256+20,0,true),(256+20,5,true),(256+20,0x1234,true),(256+12,0x1000,true),(256+72,0,true),(256+76,8,true)]{
        let mut bytes=original.clone();bytes[offset..offset+4].copy_from_slice(&if big{value.to_be_bytes()}else{value.to_le_bytes()});
        assert!(signature_fixture(&bytes,&[Architecture::Arm64],ARM).is_none(),"offset={offset},value={value}");
    }
    for(offset,value)in[(256+28+36,31u8),(256+28+37,0),(256+28+37,5)]{let mut bytes=original.clone();bytes[offset]=value;assert!(signature_fixture(&bytes,&[Architecture::Arm64],ARM).is_none());}
    let mut duplicate=original.clone();duplicate[16..20].copy_from_slice(&2u32.to_le_bytes());duplicate[20..24].copy_from_slice(&32u32.to_le_bytes());let command=duplicate[32..48].to_vec();duplicate[48..64].copy_from_slice(&command);
    assert!(signature_fixture(&duplicate,&[Architecture::Arm64],ARM).is_none());
}
#[test]
fn embedded_signature_parser_refuses_noncanonical_padding_and_oversized_cms(){
    let mut bytes=signed_shape(ARM,3);*bytes.last_mut().unwrap()=1;assert!(signature_fixture(&bytes,&[Architecture::Arm64],ARM).is_none());
    let bytes=signed_shape(ARM,1024*1024+1);assert!(signature_fixture(&bytes,&[Architecture::Arm64],ARM).is_none());
    let mut mismatch=fat(false);mismatch[8+20+4..8+20+8].copy_from_slice(&0x80000003u32.to_be_bytes());assert!(!architecture_fixture(&mismatch,&[Architecture::Arm64,Architecture::Intel64]));
}
fn signed_shape_extra(slot:u32,magic:u32,bytes:usize,algorithm:u8)->Vec<u8>{
    let length=91+bytes;let allocation=(length+15)&!15;let mut value=vec![0;256+allocation];let base=signed_shape(ARM,3);value[..256].copy_from_slice(&base[..256]);value[44..48].copy_from_slice(&(allocation as u32).to_le_bytes());
    let blob=&mut value[256..];
    for(index,word)in[0xfade0cc0u32,length as u32,3,0,36,0x10000,80,slot,91].into_iter().enumerate(){blob[index*4..index*4+4].copy_from_slice(&word.to_be_bytes());}
    blob[36..80].copy_from_slice(&base[256+28..256+72]);blob[80..91].copy_from_slice(&base[256+72..256+83]);
    blob[91..95].copy_from_slice(&magic.to_be_bytes());blob[95..99].copy_from_slice(&(bytes as u32).to_be_bytes());
    if bytes>=44{blob[91+36]=if algorithm==4{48}else{32};blob[91+37]=algorithm;}
    value
}
#[test]
fn embedded_signature_slot_types_and_exclusive_alternate_limit_are_enforced(){
    for(slot,magic,bytes)in[(2,0xfade0c01u32,12usize),(5,0xfade7171,9),(7,0xfade7172,9),(8,0xfade8181,9),(9,0xfade8181,9),(10,0xfade8181,9),(11,0xfade8181,9)]{
        assert!(signature_fixture(&signed_shape_extra(slot,magic,bytes,0),&[Architecture::Arm64],ARM).is_some());
        assert!(signature_fixture(&signed_shape_extra(slot,0xdeadbeef,bytes,0),&[Architecture::Arm64],ARM).is_none());
    }
    assert!(signature_fixture(&signed_shape_extra(0x1004,0xfade0c02,44,4),&[Architecture::Arm64],ARM).is_some());
    assert!(signature_fixture(&signed_shape_extra(0x1005,0xfade0c02,44,4),&[Architecture::Arm64],ARM).is_none());
}
