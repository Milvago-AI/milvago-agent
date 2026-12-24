//! Fixed operational inputs under Root filesystem trust. Decoding these bytes
//! does not observe code, authenticate a signer, prove consent or grant ACK.
use super::*;
pub const APPLICATION_EXPECTED_BYTES:usize=438;
#[repr(C)]
#[derive(Clone,Debug,PartialEq,Eq)]
struct NativeOperational{application:NativeInstalledApplication,service_uid:u32,service_gid:u32,runtime_sha256:[u8;32],release_commitment:[u8;32],installation_source:[u8;32]}
unsafe extern "C"{fn mlv_application_expected_decode(bytes:*const u8,length:usize,output:*mut NativeOperational)->i32;}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ApplicationOperationalInput{encoded:[u8;APPLICATION_EXPECTED_BYTES],native:NativeOperational}
/// Expected browser identities decoded from an installation input. The caller
/// must establish Root filesystem trust; these values do not observe a signer.
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct BrowserRolePins{team:String,agents:[[u8;20];2],safari:[u8;20]}
impl BrowserRolePins{
    pub fn team_id(&self)->&str{&self.team}
    pub fn agent_cdhashes(&self)->&[[u8;20];2]{&self.agents}
    pub fn safari_cdhash(&self)->&[u8;20]{&self.safari}
}
impl ApplicationOperationalInput{
    pub fn from_bytes(bytes:&[u8])->Result<Self,Error>{
        let encoded:[u8;APPLICATION_EXPECTED_BYTES]=bytes.try_into().map_err(|_|Error::Expected)?;
        let mut native=std::mem::MaybeUninit::<NativeOperational>::uninit();
        if unsafe{mlv_application_expected_decode(encoded.as_ptr(),encoded.len(),native.as_mut_ptr())}!=1{return Err(Error::Expected);}
        Ok(Self{encoded,native:unsafe{native.assume_init()}})
    }
    /// Check the actual fixed Root publication through the native reader.
    /// Success is a filesystem-input check, never signer or ACK authority.
    #[cfg(target_os="macos")]
    pub fn check_published(&self)->Result<(),Error>{
        unsafe extern "C"{
            fn mlv_identity_application_expected_open(edition:u32,team:*const std::ffi::c_char,release:*const std::ffi::c_char,cpu:u32,handle:*mut *mut std::ffi::c_void,output:*mut NativeOperational)->i32;
            fn mlv_identity_application_expected_check(handle:*mut std::ffi::c_void)->i32;
            fn mlv_identity_application_expected_close(handle:*mut std::ffi::c_void)->i32;
        }
        let app=&self.native.application.roles[0];let mut handle=std::ptr::null_mut();let mut observed=std::mem::MaybeUninit::<NativeOperational>::uninit();
        if unsafe{mlv_identity_application_expected_open(app.edition,app.team.as_ptr().cast(),app.release.as_ptr().cast(),app.cpus[0],&mut handle,observed.as_mut_ptr())}!=0{return Err(Error::Metadata);}
        if handle.is_null(){return Err(Error::Metadata);}
        let same=unsafe{observed.assume_init()}==self.native;
        let check=unsafe{mlv_identity_application_expected_check(handle)};let close=unsafe{mlv_identity_application_expected_close(handle)};
        if same&&check==0&&close==0{Ok(())}else{Err(Error::Metadata)}
    }
    pub fn bytes(&self)->&[u8;APPLICATION_EXPECTED_BYTES]{&self.encoded}
    pub fn expected(&self)->ExpectedInstalledApplication{ExpectedInstalledApplication{native:self.native.application.clone()}}
    pub fn service_uid(&self)->u32{self.native.service_uid}
    pub fn service_gid(&self)->u32{self.native.service_gid}
    pub fn runtime_sha256(&self)->&[u8;32]{&self.native.runtime_sha256}
    pub fn release_commitment(&self)->&[u8;32]{&self.native.release_commitment}
    pub fn installation_source(&self)->&[u8;32]{&self.native.installation_source}
    pub fn browser_pins(&self,edition:Edition,release:&str,architecture:Architecture)->Result<BrowserRolePins,Error>{
        let role=&self.native.application.roles[0];
        let encoded_release=role.release.split(|byte|*byte==0).next().ok_or(Error::Expected)?;
        if role.edition!=match edition{Edition::Community=>0,Edition::Commercial=>1}
            ||role.cpus[0]!=architecture.cpu()||encoded_release!=release.as_bytes(){return Err(Error::Expected);}
        let team=std::str::from_utf8(&role.team[..10]).map_err(|_|Error::Expected)?.to_owned();
        Ok(BrowserRolePins{team,agents:self.native.application.agent_pins,safari:self.native.application.cdhashes[1]})
    }
    pub fn path(&self)->std::path::PathBuf{Path::new("/Library/Application Support/Milvago").join(if self.native.application.roles[0].edition==0{"community"}else{"commercial"}).join("application-runtime.expected")}
}
impl ExpectedInstalledApplication{
    /// The actual Root publisher supplies these values from its retained
    /// complete Binding/current Source. This method only encodes expectations.
    pub fn operational_input(&self,uid:u32,gid:u32,runtime:[u8;32],commitment:[u8;32],source:[u8;32])->Result<ApplicationOperationalInput,Error>{
        let mut out=Vec::with_capacity(APPLICATION_EXPECTED_BYTES);out.extend_from_slice(b"MLVAPPEXPECTV2\0\0");
        let a=&self.native.roles[0];for value in [2,a.edition,a.cpus[0],uid,gid]{out.extend_from_slice(&value.to_be_bytes());}
        out.extend_from_slice(&a.team[..10]);out.extend_from_slice(&a.release);
        out.extend_from_slice(&hex32(std::str::from_utf8(&a.source[..64]).map_err(|_|Error::Expected)?)?);
        for hash in [runtime,commitment,source]{out.extend_from_slice(&hash);}for hash in self.native.agent_pins{out.extend_from_slice(&hash);}
        for(i,r)in self.native.roles.iter().enumerate(){out.extend_from_slice(&r.bytes.to_be_bytes());out.extend_from_slice(&r.sha256);out.extend_from_slice(&self.native.cdhashes[i]);}
        out.extend_from_slice(&self.native.selected_agent);
        let input=ApplicationOperationalInput::from_bytes(&out)?;if input.native.application!=self.native{return Err(Error::Expected);}Ok(input)
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    fn expected(edition:Edition,cpu:Architecture)->ExpectedInstalledApplication{ExpectedInstalledApplication::new(edition,"AAAAAAAAAA","9.99.1",&"11".repeat(32),cpu,[4096,8192,16384].map(|n|CapturedReviewPart::new(n,&"22".repeat(32)).unwrap()),[[7;20],[11;20]],[[12;20],[13;20],[10;20]],[7;20]).unwrap()}
    fn frame()->[u8;438]{*expected(Edition::Community,Architecture::Arm64).operational_input(2000,2001,[1;32],[2;32],[3;32]).unwrap().bytes()}
    #[test]fn application_browser_pins_bind_edition_release_cpu_and_exact_safari_role(){
        for edition in [Edition::Community,Edition::Commercial]{for cpu in [Architecture::Arm64,Architecture::Intel64]{
            let input=expected(edition,cpu).operational_input(2000,2001,[1;32],[2;32],[3;32]).unwrap();
            let pins=input.browser_pins(edition,"9.99.1",cpu).unwrap();
            assert_eq!(pins.team_id(),"AAAAAAAAAA");assert_eq!(pins.agent_cdhashes(),&[[7;20],[11;20]]);assert_eq!(pins.safari_cdhash(),&[13;20]);
            let other=if edition==Edition::Community{Edition::Commercial}else{Edition::Community};
            let foreign=if cpu==Architecture::Arm64{Architecture::Intel64}else{Architecture::Arm64};
            assert!(input.browser_pins(other,"9.99.1",cpu).is_err());
            assert!(input.browser_pins(edition,"9.99.2",cpu).is_err());
            assert!(input.browser_pins(edition,"9.99.1",foreign).is_err());
        }}
    }
    #[test]fn application_operational_frame_has_fixed_big_endian_offsets_and_native_abi(){
        unsafe extern "C"{fn mlv_application_runtime_expected_size()->usize;}
        assert_eq!(unsafe{mlv_application_runtime_expected_size()},std::mem::size_of::<NativeOperational>());
        let bytes=frame();assert_eq!(&bytes[..16],b"MLVAPPEXPECTV2\0\0");assert_eq!(&bytes[28..32],&2000u32.to_be_bytes());assert_eq!(&bytes[32..36],&2001u32.to_be_bytes());assert_eq!(&bytes[238..246],&4096u64.to_be_bytes());assert_eq!(&bytes[298..306],&8192u64.to_be_bytes());assert_eq!(&bytes[358..366],&16384u64.to_be_bytes());
        let input=ApplicationOperationalInput::from_bytes(&bytes).unwrap();assert_eq!((input.service_uid(),input.service_gid()),(2000,2001));assert_eq!(input.runtime_sha256(),&[1;32]);assert_eq!(input.release_commitment(),&[2;32]);assert_eq!(input.installation_source(),&[3;32]);
    }
    #[test]fn application_operational_frame_binds_selected_pin_and_refuses_legacy_or_nonmember(){
        let bytes=frame();assert_eq!(&bytes[16..20],&2u32.to_be_bytes());assert_eq!(&bytes[418..438],&[7;20]);
        for selected in [[0;20],[12;20],[55;20]]{let mut f=bytes;f[418..438].copy_from_slice(&selected);assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}
        let mut f=bytes;f[418..438].copy_from_slice(&[11;20]);let alternate=ApplicationOperationalInput::from_bytes(&f).unwrap();assert_eq!(alternate.expected().native.selected_agent,[11;20]);assert_ne!(alternate.bytes(),&bytes);
        for schema in [1u32,2]{let mut legacy=bytes;legacy[..16].copy_from_slice(b"MLVAPPEXPECTV1\0\0");legacy[16..20].copy_from_slice(&schema.to_be_bytes());assert!(ApplicationOperationalInput::from_bytes(&legacy).is_err());assert!(ApplicationOperationalInput::from_bytes(&legacy[..418]).is_err());}
    }
    #[test]fn application_operational_frame_roundtrips_both_editions_and_each_thin_cpu(){
        for edition in [Edition::Community,Edition::Commercial]{for cpu in [Architecture::Arm64,Architecture::Intel64]{let e=expected(edition,cpu);let f=e.operational_input(501,502,[1;32],[2;32],[3;32]).unwrap();assert_eq!(f.expected(),e);assert_eq!(ApplicationOperationalInput::from_bytes(f.bytes()).unwrap(),f);let p=Path::new("/Library/Application Support/Milvago").join(if edition==Edition::Community{"community"}else{"commercial"}).join("application-runtime.expected");assert_eq!(f.path(),p);}}
    }
    #[test]fn application_operational_frame_refuses_each_short_or_trailing_length_and_clears_native_failure(){
        let f=frame();for len in 0..438{assert!(ApplicationOperationalInput::from_bytes(&f[..len]).is_err());}let mut extra=f.to_vec();extra.push(0);assert!(ApplicationOperationalInput::from_bytes(&extra).is_err());
        let mut native=ApplicationOperationalInput::from_bytes(&f).unwrap().native;assert_eq!(unsafe{mlv_application_expected_decode(std::ptr::null(),438,&mut native)},0);assert_eq!(native.service_uid,0);assert_eq!(native.application.roles[0].bytes,0);assert_eq!(native.installation_source,[0;32]);
    }
    #[test]fn application_operational_frame_refuses_unknown_headers_cpu_and_invalid_account_ids(){
        for i in 0..16{let mut f=frame();f[i]^=1;assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}
        for(offset,values)in [(16,vec![0,1,u32::MAX]),(20,vec![2,u32::MAX]),(24,vec![0,1,ARM.swap_bytes()]),(28,vec![0,i32::MAX as u32+1,u32::MAX]),(32,vec![0,i32::MAX as u32+1,u32::MAX])]{for value in values{let mut f=frame();f[offset..offset+4].copy_from_slice(&value.to_be_bytes());assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}}
    }
    #[test]fn application_operational_frame_refuses_noncanonical_team_release_and_zero_context_digests(){
        for i in 36..46{let mut f=frame();f[i]=b'a';assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}
        for release in [b"09.1.1".as_slice(),b"1.2",b"1.2.3x",b"65536.1.1",b"1..2",b"1.2.3\0hidden"]{let mut f=frame();f[46..70].fill(0);f[46..46+release.len()].copy_from_slice(release);assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}
        for offset in [70,102,134,166]{let mut f=frame();f[offset..offset+32].fill(0);assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}
    }
    #[test]fn application_operational_frame_refuses_each_invalid_artifact_size_sha_and_zero_or_colliding_pin(){
        for at in [238,298,358]{for bytes in [0u64,32,67108865,u64::MAX]{let mut f=frame();f[at..at+8].copy_from_slice(&bytes.to_be_bytes());assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}let mut f=frame();f[at+8..at+40].fill(0);assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}
        let pins=[198,218,278,338,398];for at in pins{let mut f=frame();f[at..at+20].fill(0);assert!(ApplicationOperationalInput::from_bytes(&f).is_err());for other in pins{if at!=other{let mut f=frame();let pin:Vec<_>=f[other..other+20].to_vec();f[at..at+20].copy_from_slice(&pin);assert!(ApplicationOperationalInput::from_bytes(&f).is_err());}}}
        let mut f=frame();for at in [238,298,358]{f[at..at+8].copy_from_slice(&67108864u64.to_be_bytes());}assert!(ApplicationOperationalInput::from_bytes(&f).is_err());
    }
    #[test]fn application_operational_frame_keeps_runtime_full_commitment_and_source_independently_bound(){
        let e=expected(Edition::Community,Architecture::Arm64);let f=e.operational_input(2000,2001,[1;32],[2;32],[3;32]).unwrap();for kind in 0..3{let mut hashes=[[1;32],[2;32],[3;32]];hashes[kind][0]^=1;let other=e.operational_input(2000,2001,hashes[0],hashes[1],hashes[2]).unwrap();assert_ne!(f.bytes(),other.bytes());assert_eq!(f.expected(),other.expected());}
        for kind in 0..3{let mut h=[[1;32],[2;32],[3;32]];h[kind]=[0;32];assert!(e.operational_input(2000,2001,h[0],h[1],h[2]).is_err());}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn application_operational_frame_is_input_only_and_never_mints_native_observation(){let f=ApplicationOperationalInput::from_bytes(&frame()).unwrap();assert_eq!(inspect_installed_application(&f.expected()).err(),Some(Error::Unavailable));assert_eq!(inspect_staged_application(&f.expected()).err(),Some(Error::Unavailable));}
}
