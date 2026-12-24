//! One measured thin Agent, before the App exists. No signer or custody authority.
use super::*;
pub const APPLICATION_AGENT_PIN_BYTES:usize=128;
const MAGIC:&[u8;8]=b"MLVRPIN1";

/// Independent expected section bytes, not an observation of a candidate App.
#[derive(Debug,Clone,PartialEq,Eq)]
pub struct ExpectedApplicationAgentPins{bytes:[u8;128],edition:Edition,architecture:Architecture,agent:[u8;20]}
impl ExpectedApplicationAgentPins{
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architecture:Architecture,agent:[u8;20])->Result<Self,Error>{
        if team.len()!=10||!team.bytes().all(|c|c.is_ascii_uppercase()||c.is_ascii_digit())||!release_valid(release)||agent==[0;20]{return Err(Error::Expected);}
        let source=hex32(source)?;if source==[0;32]{return Err(Error::Expected);}
        let mut bytes=[0;128];bytes[..8].copy_from_slice(MAGIC);bytes[8..12].copy_from_slice(&1u32.to_be_bytes());
        bytes[12..16].copy_from_slice(&(match edition{Edition::Community=>0u32,Edition::Commercial=>1}).to_be_bytes());
        bytes[16..20].copy_from_slice(&architecture.cpu().to_be_bytes());bytes[24..34].copy_from_slice(team.as_bytes());
        bytes[36..36+release.len()].copy_from_slice(release.as_bytes());bytes[60..92].copy_from_slice(&source);bytes[92..112].copy_from_slice(&agent);
        Ok(Self{bytes,edition,architecture,agent})
    }
    pub fn parse(bytes:&[u8])->Result<Self,Error>{
        if bytes.len()!=128||&bytes[..8]!=MAGIC||bytes[8..12]!=1u32.to_be_bytes(){return Err(Error::Expected);}
        let word=|offset|->Result<u32,Error>{Ok(u32::from_be_bytes(bytes[offset..offset+4].try_into().map_err(|_|Error::Expected)?))};
        let edition=match word(12)?{0=>Edition::Community,1=>Edition::Commercial,_=>return Err(Error::Expected)};
        let architecture=match word(16)?{ARM=>Architecture::Arm64,INTEL=>Architecture::Intel64,_=>return Err(Error::Architecture)};
        let team=std::str::from_utf8(&bytes[24..34]).map_err(|_|Error::Expected)?;
        let release=fixed_text(&bytes[36..60])?;let source=hex(&bytes[60..92]);
        let value=Self::new(edition,team,release,&source,architecture,bytes[92..112].try_into().map_err(|_|Error::Expected)?)?;
        if value.bytes.as_slice()!=bytes{return Err(Error::Expected);}Ok(value)
    }
    pub fn encoded(&self)->&[u8;128]{&self.bytes}
    pub fn architecture(&self)->Architecture{self.architecture}
    pub fn edition(&self)->Edition{self.edition}
    pub fn agent_cdhash(&self)->&[u8;20]{&self.agent}
}
fn fixed_text(bytes:&[u8])->Result<&str,Error>{
    let end=bytes.iter().position(|c|*c==0).ok_or(Error::Expected)?;
    if bytes[end..].iter().any(|c|*c!=0){return Err(Error::Expected);}
    std::str::from_utf8(&bytes[..end]).map_err(|_|Error::Expected)
}

/// Produced only from the native signed/unsigned correspondence observation.
/// JSON carrying its bytes is transport, never a replacement for that observation.
#[derive(Debug)]
pub struct ApplicationAgentPinInput{pins:ExpectedApplicationAgentPins,signed:CapturedReviewPart,unsigned:ExpectedUnsignedAgent}
impl ApplicationAgentPinInput{
    pub fn pins(&self)->&ExpectedApplicationAgentPins{&self.pins}
    pub fn signed_agent(&self)->&CapturedReviewPart{&self.signed}
    pub fn unsigned_agent(&self)->&ExpectedUnsignedAgent{&self.unsigned}
}
pub fn prepare_application_agent_pins(agent:&SignedAgentBuildObservation)->Result<ApplicationAgentPinInput,Error>{
    let signed=agent.signed();let native=&signed.expected.native;
    if native.count!=1||signed.architectures().len()!=1{return Err(Error::Architecture);}
    let hash=&signed.architectures()[0];let architecture=hash.architecture();
    if native.cpus!=[architecture.cpu(),0]||signed.expected.architectures!=[architecture]{return Err(Error::Architecture);}
    if hash.signing_flags()&0x12000!=0x12000||hash.signing_flags()&2!=0||!matches!(hash.digest_algorithm(),2|4){return Err(Error::Signature);}
    let edition=match native.edition{0=>Edition::Community,1=>Edition::Commercial,_=>return Err(Error::Metadata)};
    let binary=if edition==Edition::Community{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    if native.profile!=1||fixed_text(&native.binary)?!=binary{return Err(Error::Metadata);}
    if native.bytes!=signed.bytes()||native.sha256!=*signed.sha256()||agent.unsigned().bytes()>=signed.bytes(){return Err(Error::Snapshot);}
    let pins=ExpectedApplicationAgentPins::new(edition,fixed_text(&native.team)?,fixed_text(&native.release)?,fixed_text(&native.source)?,architecture,*hash.cdhash())?;
    let part=CapturedReviewPart::new(signed.bytes(),&hex(signed.sha256()))?;
    Ok(ApplicationAgentPinInput{pins,signed:part,unsigned:agent.unsigned().clone()})
}

#[cfg(test)]
mod tests{
    use super::*;
    unsafe extern "C"{
        fn mlv_application_agent_pin_bytes(expected:*const NativeExpected,agent:*const u8,output:*mut u8)->i32;
        fn mlv_application_agent_pins_match(fd:i32,expected:*const NativeExpected,pins:*const u8)->i32;
    }
    fn expected(edition:Edition,architecture:Architecture,proxy:bool)->ExpectedAgent{
        ExpectedAgent::new(edition,"AAAAAAAAAA","9.99.1",&"11".repeat(32),if edition==Edition::Community{"milvago-browser-agent"}else{"milvago-commercial-bridge"},proxy,&[architecture],16384,&"22".repeat(32)).unwrap()
    }
    #[test]
    fn application_agent_pins_select_one_observed_agent_per_architecture(){
        for edition in [Edition::Community,Edition::Commercial]{for(architecture,pin)in [(Architecture::Arm64,7),(Architecture::Intel64,11)]{
            let expected=expected(edition,architecture,true);let unsigned=ExpectedUnsignedAgent::new(8192,&"33".repeat(32)).unwrap();
            let observed=correspondence::runtime_fixture(&expected,&unsigned,pin);let input=prepare_application_agent_pins(&observed).unwrap();
            assert_eq!(input.pins().agent_cdhash(),&[pin;20]);assert_eq!(input.pins().architecture(),architecture);assert_eq!(input.pins().edition(),edition);
            assert_eq!((input.signed_agent().bytes(),input.signed_agent().sha256()),(16384,&[0x22;32]));assert_eq!(input.unsigned_agent(),&unsigned);
            assert_eq!(ExpectedApplicationAgentPins::parse(input.pins().encoded()).unwrap(),*input.pins());
        }}
    }
    #[test]
    fn application_agent_pins_refuse_non_proxy_and_insufficient_signing_flags(){
        let unsigned=ExpectedUnsignedAgent::new(8192,&"33".repeat(32)).unwrap();
        let observed=correspondence::runtime_fixture(&expected(Edition::Community,Architecture::Arm64,false),&unsigned,7);assert!(prepare_application_agent_pins(&observed).is_err());
        for flags in [0,0x10000,0x12002]{let mut observed=correspondence::runtime_fixture(&expected(Edition::Community,Architecture::Arm64,true),&unsigned,7);correspondence::set_runtime_fixture_flags(&mut observed,flags);assert!(prepare_application_agent_pins(&observed).is_err());}
    }
    #[test]
    fn application_agent_pins_frame_is_exact_and_padding_is_not_input(){
        let pins=ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),Architecture::Arm64,[7;20]).unwrap();let bytes=pins.encoded();
        assert_eq!(&bytes[..8],b"MLVRPIN1");assert_eq!(&bytes[16..20],&ARM.to_be_bytes());assert_eq!(&bytes[92..112],&[7;20]);
        for index in [0,8,12,16,20,23,34,35,59,112,127]{let mut bad=*bytes;bad[index]^=0x80;assert!(ExpectedApplicationAgentPins::parse(&bad).is_err(),"offset {index}");}
        for bad in [bytes[..127].to_vec(),[bytes.as_slice(),&[0]].concat(),b"\x89PNG\r\n".to_vec()]{assert!(ExpectedApplicationAgentPins::parse(&bad).is_err());}
    }
    #[test]
    fn application_agent_pins_reject_hostile_context_and_zero_measurements(){
        for(team,release,source,pin)in [("*","9.99.1","11".repeat(32),[7;20]),("AAAAAAAAAA","1\0.2.3","11".repeat(32),[7;20]),("AAAAAAAAAA","9.99.1","00".repeat(32),[7;20]),("AAAAAAAAAA","9.99.1","11".repeat(32),[0;20])]{assert!(ExpectedApplicationAgentPins::new(Edition::Community,team,release,&source,Architecture::Arm64,pin).is_err());}
    }
    #[test]
    fn application_agent_pins_native_expectation_matches_independent_rust_bytes(){
        for edition in [Edition::Community,Edition::Commercial]{for architecture in [Architecture::Arm64,Architecture::Intel64]{
            let mut e=ExpectedAgent::new(edition,"AAAAAAAAAA","9.99.1",&"11".repeat(32),"milvago-safari-app",false,&[architecture],312,&"22".repeat(32)).unwrap().native;e.profile=6;
            let rust=ExpectedApplicationAgentPins::new(edition,"AAAAAAAAAA","9.99.1",&"11".repeat(32),architecture,[7;20]).unwrap();let mut out=[0;128];
            assert_eq!(unsafe{mlv_application_agent_pin_bytes(&e,[7;20].as_ptr(),out.as_mut_ptr())},1);assert_eq!(&out,rust.encoded());
            let mut bad=e.clone();bad.count=2;assert_eq!(unsafe{mlv_application_agent_pin_bytes(&bad,[7;20].as_ptr(),out.as_mut_ptr())},0);
            assert_eq!(unsafe{mlv_application_agent_pin_bytes(&e,[0;20].as_ptr(),out.as_mut_ptr())},0);
        }}
    }
    #[test]
    fn application_agent_pins_native_byte_reader_refuses_changed_vm_flags_aliases_and_pin(){
        use std::{io::{Seek,SeekFrom,Write},os::fd::AsRawFd,sync::atomic::{AtomicU64,Ordering}};
        static NEXT:AtomicU64=AtomicU64::new(1);
        let path=std::path::PathBuf::from(std::env::var_os("TMPDIR").expect("isolated scratch")).join(format!("root-pin-reader-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        let mut file=std::fs::OpenOptions::new().read(true).write(true).create_new(true).open(&path).unwrap();
        let mut e=ExpectedAgent::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),"milvago-safari-app",false,&[Architecture::Arm64],312,&"22".repeat(32)).unwrap().native;e.profile=6;
        let pins=ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),Architecture::Arm64,[7;20]).unwrap();
        // Minimal byte-predicate fixture, deliberately not an Apple signature or
        // complete runnable Mach-O. Native bundle/code checks remain separate.
        let mut good=vec![0;312];let word=|b:&mut Vec<u8>,at:usize,v:u32|b[at..at+4].copy_from_slice(&v.to_le_bytes());
        let wide=|b:&mut Vec<u8>,at:usize,v:u64|b[at..at+8].copy_from_slice(&v.to_le_bytes());
        for(at,v)in [(0,0xfeedfacf),(4,ARM),(12,2),(16,1),(20,152),(32,0x19),(36,152),(88,5),(92,5),(96,1)]{word(&mut good,at,v);}
        good[40..46].copy_from_slice(b"__TEXT");wide(&mut good,56,0x100000000);wide(&mut good,64,4096);wide(&mut good,80,312);
        good[104..115].copy_from_slice(b"__mlv_rpins");good[120..126].copy_from_slice(b"__TEXT");wide(&mut good,136,0x100000000+184);wide(&mut good,144,128);word(&mut good,152,184);good[184..].copy_from_slice(pins.encoded());
        let mut check=|bytes:&[u8]|{file.seek(SeekFrom::Start(0)).unwrap();file.write_all(bytes).unwrap();file.set_len(bytes.len()as u64).unwrap();file.sync_all().unwrap();let mut expected=e.clone();expected.bytes=bytes.len()as u64;unsafe{mlv_application_agent_pins_match(file.as_raw_fd(),&expected,pins.encoded().as_ptr())}};
        assert_eq!(check(&good),1);
        for(at,value,size)in [(64,1u64,8),(100,1,4),(88,7,4),(136,0x100000000+4096,8),(152,313,4),(184+92,55,1),(160,1,4),(164,1,4),(168,1,4)]{
            let mut bad=good.clone();bad[at..at+size].copy_from_slice(&value.to_le_bytes()[..size]);assert_eq!(check(&bad),0,"offset {at}");
        }
        // A second opaque command carries the expected bytes. The section's
        // file/VM relation still agrees; only the command-overlap rule refuses.
        let mut overlap=good[..184].to_vec();overlap.resize(320,0);word(&mut overlap,16,2);word(&mut overlap,20,288);wide(&mut overlap,80,320);
        wide(&mut overlap,136,0x100000000+192);word(&mut overlap,152,192);word(&mut overlap,184,0x1b);word(&mut overlap,188,136);overlap[192..].copy_from_slice(pins.encoded());
        assert_eq!(check(&overlap),0);
        assert_eq!(check(&good),1);drop(check);drop(file);std::fs::remove_file(path).unwrap();
    }
}
