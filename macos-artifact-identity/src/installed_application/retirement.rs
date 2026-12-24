//! Canonical retirement input. This value cannot mint an active expectation,
//! a native observation, OS completion or permission to delete installed data.
use super::*;
#[repr(C)]
#[derive(Clone,Debug,PartialEq,Eq)]
struct NativeRetirement{edition:u32,operation:[u8;16],boot:[u8;16],source:[u8;32],release_commitment:[u8;32],publication:[[u8;32];2]}
unsafe extern "C"{fn mlv_application_retirement_decode(bytes:*const u8,length:usize,output:*mut NativeRetirement)->i32;}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ApplicationRetirementRequest{encoded:Vec<u8>,native:NativeRetirement}
impl ApplicationRetirementRequest{
    pub fn from_bytes(bytes:&[u8])->Result<Self,Error>{
        if bytes.is_empty()||bytes.len()>4096{return Err(Error::Expected);}
        let mut out=std::mem::MaybeUninit::<NativeRetirement>::uninit();
        if unsafe{mlv_application_retirement_decode(bytes.as_ptr(),bytes.len(),out.as_mut_ptr())}!=1{return Err(Error::Expected);}
        Ok(Self{encoded:bytes.to_vec(),native:unsafe{out.assume_init()}})
    }
    pub fn bytes(&self)->&[u8]{&self.encoded}
    pub fn edition(&self)->Edition{if self.native.edition==0{Edition::Community}else{Edition::Commercial}}
    pub fn operation(&self)->&[u8;16]{&self.native.operation}
    pub fn boot(&self)->&[u8;16]{&self.native.boot}
    pub fn source(&self)->&[u8;32]{&self.native.source}
    pub fn release_commitment(&self)->&[u8;32]{&self.native.release_commitment}
    pub fn publication(&self)->&[[u8;32];2]{&self.native.publication}
}
#[cfg(test)]
mod tests{
    use super::*;
    fn digest(value:u8)->String{format!("[{}]",vec![value.to_string();32].join(","))}
    fn request(edition:&str)->Vec<u8>{format!("{{\"schema\":1,\"kind\":\"macos-service-retirement\",\"operation\":\"11111111-1111-4111-8111-111111111111\",\"boot\":\"22222222-2222-4222-8222-222222222222\",\"edition\":\"{edition}\",\"source\":{},\"release\":{},\"publication\":[{},{}]}}",digest(1),digest(2),digest(3),digest(4)).into_bytes()}
    #[test]fn application_retirement_request_canonical_editions_and_native_abi(){
        unsafe extern "C"{fn mlv_application_retirement_request_size()->usize;}
        assert_eq!(unsafe{mlv_application_retirement_request_size()},std::mem::size_of::<NativeRetirement>());
        for (name,edition) in [("community",Edition::Community),("commercial",Edition::Commercial)]{
            let bytes=request(name);let value=ApplicationRetirementRequest::from_bytes(&bytes).unwrap();assert_eq!(value.bytes(),bytes);assert_eq!(value.edition(),edition);assert_eq!(value.source(),&[1;32]);assert_eq!(value.release_commitment(),&[2;32]);assert_eq!(value.publication(),&[[3;32],[4;32]]);
        }
    }
    #[test]fn application_retirement_request_rejects_all_truncations_trailing_and_oversize(){
        let bytes=request("community");for length in 0..bytes.len(){assert!(ApplicationRetirementRequest::from_bytes(&bytes[..length]).is_err());}
        for tail in [b" ".as_slice(),b"\n",b"{}",b"\0"]{let mut bad=bytes.clone();bad.extend_from_slice(tail);assert!(ApplicationRetirementRequest::from_bytes(&bad).is_err());}
        assert!(ApplicationRetirementRequest::from_bytes(&vec![b'x';4097]).is_err());
    }
    #[test]fn application_retirement_request_rejects_reordered_duplicate_unknown_and_image_fields(){
        let text=String::from_utf8(request("community")).unwrap();
        for replacement in ["{\"image\":true,","{\"kind\":\"macos-service-retirement\",\"schema\":1,","{\"schema\":1,\"schema\":1,","{\"schema\":true,","{\"schema\":1.0,","{\"schema\":\"1\",","{\"schema\":{},","{\"schema\":2,","{ \"schema\":1,"]{
            let bad=text.replacen("{\"schema\":1,",replacement,1);assert!(ApplicationRetirementRequest::from_bytes(bad.as_bytes()).is_err());
        }
    }
    #[test]fn application_retirement_request_rejects_noncanonical_or_invalid_uuid_and_edition(){
        let text=String::from_utf8(request("community")).unwrap();
        for value in ["00000000-0000-0000-0000-000000000000","ffffffff-ffff-ffff-ffff-ffffffffffff","AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA","11111111_1111-4111-8111-111111111111","11111111-1111-4111-8111-11111111111x"]{
            let bad=text.replace("11111111-1111-4111-8111-111111111111",value);assert!(ApplicationRetirementRequest::from_bytes(bad.as_bytes()).is_err());
        }
        for value in ["Community","commercial ","", "other"]{assert!(ApplicationRetirementRequest::from_bytes(&request(value)).is_err());}
    }
    #[test]fn application_retirement_request_rejects_wrong_array_lengths_scalars_and_zero_digests(){
        let text=String::from_utf8(request("community")).unwrap();
        for value in ["0","true","null","{}","[1]","[256]","[-1]","[01]","[1.0]"]{
            let bad=text.replacen(&digest(1),value,1);assert!(ApplicationRetirementRequest::from_bytes(bad.as_bytes()).is_err());
        }
        for count in [31,33]{let bad=text.replacen(&digest(1),&format!("[{}]",vec!["1";count].join(",")),1);assert!(ApplicationRetirementRequest::from_bytes(bad.as_bytes()).is_err());}
        for value in 1..=4{let bad=text.replacen(&digest(value),&digest(0),1);assert!(ApplicationRetirementRequest::from_bytes(bad.as_bytes()).is_err());}
        for scalar in ["256","-1","01","1.0","true","{}"]{let array=format!("[{scalar},{}]",vec!["1";31].join(","));let bad=text.replacen(&digest(1),&array,1);assert!(ApplicationRetirementRequest::from_bytes(bad.as_bytes()).is_err());}
    }
    #[test]fn application_retirement_request_native_failure_clears_every_output_field(){
        let mut out=ApplicationRetirementRequest::from_bytes(&request("community")).unwrap().native;
        assert_eq!(unsafe{mlv_application_retirement_decode(std::ptr::null(),4096,&mut out)},0);assert_eq!(out.operation,[0;16]);assert_eq!(out.boot,[0;16]);assert_eq!(out.source,[0;32]);assert_eq!(out.release_commitment,[0;32]);assert_eq!(out.publication,[[0;32];2]);
    }
}
