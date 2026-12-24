//! Closed paths for a retained release transition. These values do not prove
//! manifest admission, artifact identity, or permission to execute an artifact.
use super::*;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[repr(u32)]
pub enum ReleaseStage{Source=1,Staging=2,Executable=3}

#[repr(C)]
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ReleaseLocation{stage:u32,operation:[u8;37]}
unsafe extern "C"{
    fn mlv_release_location_valid(location:*const ReleaseLocation)->i32;
    fn mlv_release_location_path(location:*const ReleaseLocation,edition:u32,role:u32,output:*mut std::ffi::c_char,capacity:usize)->i32;
}
impl ReleaseLocation{
    pub fn new(operation:&str,stage:ReleaseStage)->Result<Self,Error>{
        if operation.len()!=36{return Err(Error::Expected);}
        let mut value=Self{stage:stage as u32,operation:[0;37]};value.operation[..36].copy_from_slice(operation.as_bytes());
        if unsafe{mlv_release_location_valid(&value)}!=1{return Err(Error::Expected);}Ok(value)
    }
    pub fn path(&self,edition:Edition)->Result<std::path::PathBuf,Error>{self.artifact_path(if edition==Edition::Community{0}else{1},4)}
    pub(crate) fn artifact_path(&self,edition:u32,role:u32)->Result<std::path::PathBuf,Error>{
        let mut output=[0u8;384];
        if unsafe{mlv_release_location_path(self,edition,role,output.as_mut_ptr().cast(),output.len())}!=1{return Err(Error::Expected);}
        let end=output.iter().position(|c|*c==0).ok_or(Error::Expected)?;
        Ok(Path::new(std::str::from_utf8(&output[..end]).map_err(|_|Error::Expected)?).to_owned())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    const UUID:&str="12345678-1234-4234-9234-123456789abc";
    #[test]fn release_location_has_only_canonical_nonreserved_uuid_and_closed_stages(){
        for text in ["","../bin", "00000000-0000-0000-0000-000000000000","ffffffff-ffff-ffff-ffff-ffffffffffff","12345678-1234-4234-9234-123456789ABC","12345678/1234-4234-9234-123456789abc","12345678-1234-4234-9234-123456789ab\0"]{assert_eq!(ReleaseLocation::new(text,ReleaseStage::Source),Err(Error::Expected));}
        let mut value=ReleaseLocation::new(UUID,ReleaseStage::Source).unwrap();value.stage=0;assert_eq!(value.path(Edition::Community),Err(Error::Expected));
        value.stage=4;assert_eq!(value.path(Edition::Community),Err(Error::Expected));
        value.stage=1;value.operation[36]=b'x';assert_eq!(value.path(Edition::Community),Err(Error::Expected));
    }
    #[test]fn release_location_paths_are_separate_for_both_editions_stages_and_roles(){
        for (edition,label,agent,app) in [(Edition::Community,"community","milvago-browser-agent","Milvago Community.app"),(Edition::Commercial,"commercial","milvago-commercial-bridge","Milvago Enterprise.app")]{
            for(stage,directory)in [(ReleaseStage::Source,"release-source"),(ReleaseStage::Staging,"release-staging")]{
                let location=ReleaseLocation::new(UUID,stage).unwrap();let base=format!("/Library/Application Support/Milvago/{label}/installation/{directory}/{UUID}");
                assert_eq!(location.path(edition).unwrap(),Path::new(&base));
                for(role,name)in [agent,"milvago-code-verifier","Milvago Review.app",app].into_iter().enumerate(){assert_eq!(location.artifact_path(if edition==Edition::Community{0}else{1},role as u32).unwrap(),Path::new(&base).join(name));}
                assert_eq!(location.artifact_path(2,0),Err(Error::Expected));assert_eq!(location.artifact_path(0,5),Err(Error::Expected));
            }
        }
    }
    #[test]fn release_location_c_boundary_is_bounded_and_abi_checked(){
        unsafe extern "C"{fn mlv_release_location_size()->usize;}
        assert_eq!(unsafe{mlv_release_location_size()},std::mem::size_of::<ReleaseLocation>());
        let location=ReleaseLocation::new(UUID,ReleaseStage::Source).unwrap();let mut output=[0x55u8;8];
        assert_eq!(unsafe{mlv_release_location_path(&location,0,0,output.as_mut_ptr().cast(),output.len())},0);assert_eq!(output[0],0);
        assert_eq!(unsafe{mlv_release_location_valid(std::ptr::null())},0);
    }
    #[test]fn release_executable_location_exposes_only_the_agent_and_its_private_root(){
        for(edition,label,name)in [(Edition::Community,"community","milvago-browser-agent"),(Edition::Commercial,"commercial","milvago-commercial-bridge")]{
            let location=ReleaseLocation::new(UUID,ReleaseStage::Executable).unwrap();
            let base=Path::new("/Library/Application Support/Milvago").join(label).join("installation/release-executable").join(UUID);
            let numeric=if edition==Edition::Community{0}else{1};
            assert_eq!(location.path(edition).unwrap(),base);assert_eq!(location.artifact_path(numeric,0).unwrap(),base.join(name));
            for role in [1,2,3,5,u32::MAX]{assert_eq!(location.artifact_path(numeric,role),Err(Error::Expected));}
        }
    }
}
