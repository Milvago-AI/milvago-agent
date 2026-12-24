//! Portable fixtures cover only inventory/format predicates, never signatures.
use super::*;
use std::{fs::{self,File},os::{fd::AsRawFd,unix::fs::{OpenOptionsExt,PermissionsExt}},path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
unsafe extern "C"{
    fn mlv_review_tree_open(root:i32,fds:*mut i32)->i32;
    fn mlv_review_unsigned_tree_open(root:i32,fds:*mut i32)->i32;
    fn mlv_review_unsigned_tree_valid(root:i32,fds:*const i32)->i32;
    fn mlv_review_tree_valid(root:i32,fds:*const i32)->i32;
    fn mlv_review_tree_close(fds:*mut i32)->i32;
    fn mlv_review_info_matches(fd:i32,expected:*const NativeExpected,info:*const u8,bytes:usize)->i32;
}
struct Fixture(PathBuf);
impl Fixture{
    fn new()->Self{
        static NEXT:AtomicU64=AtomicU64::new(0);
        let scratch=PathBuf::from(std::env::var("MILVAGO_IDENTITY_TEST_SCRATCH").expect("assigned sandbox scratch"));
        let tmp=PathBuf::from(std::env::var("TMPDIR").expect("sandbox TMPDIR"));
        assert!(scratch.is_absolute()&&scratch.file_name()==Some(std::ffi::OsStr::new("scratch"))&&tmp.starts_with(&scratch));
        let path=tmp.join(format!("review-tree-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();
        for dir in ["Contents","Contents/MacOS","Contents/_CodeSignature"]{let dir=path.join(dir);fs::create_dir(&dir).unwrap();fs::set_permissions(dir,fs::Permissions::from_mode(0o700)).unwrap();}
        let fixture=Self(path);
        for path in ["Contents/Info.plist","Contents/MacOS/milvago-macos-review","Contents/MacOS/milvago-code-verifier","Contents/_CodeSignature/CodeResources"]{fixture.write(path);}
        fixture
    }
    fn write(&self,path:&str){use std::io::Write;let mut file=fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(self.0.join(path)).unwrap();file.write_all(b"fixture").unwrap();}
    fn unsigned()->Self{let fixture=Self::new();fs::remove_dir_all(fixture.0.join("Contents/_CodeSignature")).unwrap();fixture}
    fn inspect_unsigned(&self,f:impl FnOnce(i32,&[i32;7],bool)){
        let root=File::open(&self.0).unwrap();let mut fds=[-1;7];let ok=unsafe{mlv_review_unsigned_tree_open(root.as_raw_fd(),fds.as_mut_ptr())}==1;
        f(root.as_raw_fd(),&fds,ok);assert_eq!(unsafe{mlv_review_tree_close(fds.as_mut_ptr())},1);
    }
    fn inspect(&self,f:impl FnOnce(i32,&[i32;7],bool)){
        let root=File::open(&self.0).unwrap();let mut fds=[-1;7];let ok=unsafe{mlv_review_tree_open(root.as_raw_fd(),fds.as_mut_ptr())}==1;
        f(root.as_raw_fd(),&fds,ok);assert_eq!(unsafe{mlv_review_tree_close(fds.as_mut_ptr())},1);
    }
}
impl Drop for Fixture{fn drop(&mut self){fs::remove_dir_all(&self.0).unwrap();}}
#[test]fn review_inventory_accepts_only_the_four_file_tree(){
    let fixture=Fixture::new();fixture.inspect(|root,fds,ok|{assert!(ok);assert_eq!(unsafe{mlv_review_tree_valid(root,fds.as_ptr())},1);});
}
#[test]fn review_inventory_refuses_extra_and_missing_entries_at_every_level(){
    for extra in ["extra","Contents/extra","Contents/MacOS/extra","Contents/_CodeSignature/extra"]{let fixture=Fixture::new();fixture.write(extra);fixture.inspect(|_,_,ok|assert!(!ok));}
    for missing in ["Contents/Info.plist","Contents/MacOS/milvago-macos-review","Contents/MacOS/milvago-code-verifier","Contents/_CodeSignature/CodeResources"]{let fixture=Fixture::new();fs::remove_file(fixture.0.join(missing)).unwrap();fixture.inspect(|_,_,ok|assert!(!ok));}
}
#[test]fn review_inventory_refuses_symlinks_hardlinks_wrong_modes_and_empty_files(){
    let path="Contents/Info.plist";
    for case in 0..5{
        let fixture=Fixture::new();let info=fixture.0.join(path);
        match case{
            0=>{fs::remove_file(&info).unwrap();std::os::unix::fs::symlink("MacOS/milvago-macos-review",&info).unwrap();},
            1=>{fs::remove_file(&info).unwrap();fs::hard_link(fixture.0.join("Contents/MacOS/milvago-macos-review"),&info).unwrap();},
            2=>fs::set_permissions(&info,fs::Permissions::from_mode(0o644)).unwrap(),
            3=>File::options().write(true).open(&info).unwrap().set_len(0).unwrap(),
            _=>fs::set_permissions(fixture.0.join("Contents/MacOS"),fs::Permissions::from_mode(0o777)).unwrap(),
        }
        fixture.inspect(|_,_,ok|assert!(!ok));
    }
}
#[test]fn review_inventory_detects_replaced_files_while_original_descriptors_are_open(){
    let fixture=Fixture::new();fixture.inspect(|root,fds,ok|{
        assert!(ok);let path="Contents/MacOS/milvago-code-verifier";
        fs::rename(fixture.0.join(path),fixture.0.join("held-old-verifier")).unwrap();fixture.write(path);
        fs::remove_file(fixture.0.join("held-old-verifier")).unwrap();
        assert_eq!(unsafe{mlv_review_tree_valid(root,fds.as_ptr())},0);
    });
}
fn thin(cpu:u32,info:&[u8])->Vec<u8>{
    let mut data=vec![0u8;4096];
    for(i,value)in[0xfeedfacfu32,cpu,if cpu==ARM{0}else{3},2,1,152,0,0].into_iter().enumerate(){data[4*i..4*i+4].copy_from_slice(&value.to_le_bytes());}
    data[32..36].copy_from_slice(&0x19u32.to_le_bytes());data[36..40].copy_from_slice(&152u32.to_le_bytes());data[40..46].copy_from_slice(b"__TEXT");
    data[56..64].copy_from_slice(&0x100000000u64.to_le_bytes());data[64..72].copy_from_slice(&4096u64.to_le_bytes());data[80..88].copy_from_slice(&4096u64.to_le_bytes());data[96..100].copy_from_slice(&1u32.to_le_bytes());
    data[88..92].copy_from_slice(&5u32.to_le_bytes());data[92..96].copy_from_slice(&5u32.to_le_bytes());
    data[104..116].copy_from_slice(b"__info_plist");data[120..126].copy_from_slice(b"__TEXT");data[136..144].copy_from_slice(&0x100000200u64.to_le_bytes());data[144..152].copy_from_slice(&(info.len()as u64).to_le_bytes());data[152..156].copy_from_slice(&512u32.to_le_bytes());data[512..512+info.len()].copy_from_slice(info);data
}
fn check_info(data:&[u8],arches:&[Architecture],info:&[u8])->bool{
    super::tests::with_fixture(data,arches,|fd,expected|unsafe{mlv_review_info_matches(fd,expected,info.as_ptr(),info.len())}==1)
}
#[test]fn review_embedded_info_requires_identical_bytes_in_each_thin_architecture(){
    let info=b"bounded synthetic plist bytes";
    for arch in [Architecture::Arm64,Architecture::Intel64]{assert!(check_info(&thin(arch.cpu(),info),&[arch],info));assert!(!check_info(&thin(arch.cpu(),info),&[arch],b"different"));}
}
#[test]fn review_embedded_info_refuses_overflows_wrong_sections_and_header_overlap(){
    let info=b"bounded synthetic plist bytes";let original=thin(ARM,info);
    for(offset,bytes)in[(20,0u32.to_le_bytes().to_vec()),(36,144u32.to_le_bytes().to_vec()),(96,129u32.to_le_bytes().to_vec()),(152,32u32.to_le_bytes().to_vec()),(152,u32::MAX.to_le_bytes().to_vec()),(168,1u32.to_le_bytes().to_vec()),(144,u64::MAX.to_le_bytes().to_vec()),(104,b"__other_name".to_vec()),(120,b"__DATA".to_vec())]{
        let mut data=original.clone();data[offset..offset+bytes.len()].copy_from_slice(&bytes);assert!(!check_info(&data,&[Architecture::Arm64],info),"offset={offset}");
    }
}
#[test]fn review_embedded_info_checks_both_fat_slices_without_cross_slice_offsets(){
    let info=b"bounded synthetic plist bytes";
    for wide in [false,true]{
        let mut data=vec![0u8;12288];data[..4].copy_from_slice(&(if wide{0xcafebabfu32}else{0xcafebabe}).to_be_bytes());data[4..8].copy_from_slice(&2u32.to_be_bytes());
        for(i,cpu)in[ARM,INTEL].into_iter().enumerate(){let pos=8+i*if wide{32}else{20};data[pos..pos+4].copy_from_slice(&cpu.to_be_bytes());data[pos+4..pos+8].copy_from_slice(&(if cpu==ARM{0u32}else{3}).to_be_bytes());
            if wide{data[pos+8..pos+16].copy_from_slice(&(4096u64*(i as u64+1)).to_be_bytes());data[pos+16..pos+24].copy_from_slice(&4096u64.to_be_bytes());data[pos+24..pos+28].copy_from_slice(&12u32.to_be_bytes());}
            else{data[pos+8..pos+12].copy_from_slice(&(4096u32*(i as u32+1)).to_be_bytes());data[pos+12..pos+16].copy_from_slice(&4096u32.to_be_bytes());data[pos+16..pos+20].copy_from_slice(&12u32.to_be_bytes());}
            data[4096*(i+1)..4096*(i+2)].copy_from_slice(&thin(cpu,info));
        }
        let arches=[Architecture::Arm64,Architecture::Intel64];assert!(check_info(&data,&arches,info));data[8192+512]^=1;assert!(!check_info(&data,&arches,info));
    }
}

#[test]fn unsigned_review_tree_requires_exactly_three_files_and_two_directories(){
    let fixture=Fixture::unsigned();fixture.inspect_unsigned(|root,fds,ok|{assert!(ok);assert_eq!(fds[2],-1);assert_eq!(fds[6],-1);assert_eq!(unsafe{mlv_review_unsigned_tree_valid(root,fds.as_ptr())},1);});
    fixture.inspect(|_,_,ok|assert!(!ok));
}
#[test]fn unsigned_review_tree_refuses_signature_directories_and_missing_helpers(){
    Fixture::new().inspect_unsigned(|_,_,ok|assert!(!ok));
    let fixture=Fixture::unsigned();fs::create_dir(fixture.0.join("Contents/_CodeSignature")).unwrap();fixture.inspect_unsigned(|_,_,ok|assert!(!ok));
    let fixture=Fixture::unsigned();fs::remove_file(fixture.0.join("Contents/MacOS/milvago-code-verifier")).unwrap();fixture.inspect_unsigned(|_,_,ok|assert!(!ok));
}
#[test]fn unsigned_review_tree_detects_substituted_helper_with_retained_descriptors(){
    let fixture=Fixture::unsigned();fixture.inspect_unsigned(|root,fds,ok|{assert!(ok);let path=fixture.0.join("Contents/MacOS/milvago-code-verifier");fs::remove_file(&path).unwrap();fixture.write("Contents/MacOS/milvago-code-verifier");assert_eq!(unsafe{mlv_review_unsigned_tree_valid(root,fds.as_ptr())},0);});
}

#[test]fn review_embedded_info_requires_matching_vm_and_file_mapping(){
    let info=b"bounded synthetic plist bytes";let original=thin(ARM,info);
    let mut shifted=original.clone();shifted[136..144].copy_from_slice(&0x100000210u64.to_le_bytes());
    assert!(!check_info(&shifted,&[Architecture::Arm64],info));
    let mut padding=original; padding[768..768+info.len()].copy_from_slice(info);padding[152..156].copy_from_slice(&768u32.to_le_bytes());
    assert!(!check_info(&padding,&[Architecture::Arm64],info));
}
#[test]fn review_embedded_info_refuses_changed_protections_attributes_and_relocations(){
    let info=b"bounded synthetic plist bytes";let original=thin(ARM,info);
    for(offset,value)in[(88,0u32),(92,7),(100,1),(160,1),(164,1),(168,0x80000000),(172,1),(176,1),(180,1)]{
        let mut data=original.clone();data[offset..offset+4].copy_from_slice(&value.to_le_bytes());
        assert!(!check_info(&data,&[Architecture::Arm64],info),"offset={offset}");
    }
}
