//! Private application-verifier frames. They cannot be decoded as helper frames.
use super::Error;
use crate::{detection::{ApplicationBuild,ExecutableBuild,ApplicationOrigin,ApplicationSigning,QualifiedSystem,SystemArchitecture},proxy::application::ApplicationPolicy};
use sha2::{Digest,Sha256};

const MAGIC:&[u8;8]=b"MLVPCA01";
const REPLY:&[u8;8]=b"MLVPRA01";
const BINARY_MAGIC:&[u8;8]=b"MLVPCA02";
const BINARY_REPLY:&[u8;8]=b"MLVPRA02";
pub(in crate::proxy) const APPLICATION_INPUT_LIMIT:usize=1024;

pub(in crate::proxy) struct ApplicationRequest{
    pub(in crate::proxy) nonce:[u8;32],pub(in crate::proxy) audit:[u32;8],pub(in crate::proxy) uid:u32,
    pub(in crate::proxy) budget_ms:u32,pub(in crate::proxy) policy:ApplicationPolicy,
}
impl ApplicationRequest{
    pub(in crate::proxy) fn is_frame(bytes:&[u8])->bool{bytes.starts_with(MAGIC)||bytes.starts_with(BINARY_MAGIC)}
    fn reply_magic(&self)->&'static[u8;8]{if self.policy.binary.is_some(){BINARY_REPLY}else{REPLY}}
    pub(in crate::proxy) fn encode(&self)->Vec<u8>{
        let mut out=Vec::with_capacity(APPLICATION_INPUT_LIMIT);out.extend_from_slice(if self.policy.binary.is_some(){BINARY_MAGIC}else{MAGIC});out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.uid.to_le_bytes());for value in self.audit{out.extend_from_slice(&value.to_le_bytes());}
        out.extend_from_slice(&self.budget_ms.to_le_bytes());
        let version=env!("CARGO_PKG_VERSION").as_bytes();out.push(version.len()as u8);out.extend_from_slice(version);
        out.push(match self.policy.origin{ApplicationOrigin::DeveloperId=>1,ApplicationOrigin::AppStore=>2});
        out.push(match self.policy.architecture{SystemArchitecture::Arm64=>1,SystemArchitecture::X86_64=>2});
        let mut values=vec![&self.policy.team,&self.policy.identifier];
        if let Some(version)=&self.policy.binary{values.push(version);}else{values.extend([&self.policy.bundle,&self.policy.short]);}
        values.extend([&self.policy.system_version,&self.policy.system_build]);
        for value in values{
            out.extend_from_slice(&(value.len()as u16).to_le_bytes());out.extend_from_slice(value.as_bytes());
        }
        out.extend_from_slice(&self.policy.cdhash);out
    }
    pub(in crate::proxy) fn decode(bytes:&[u8])->Result<Self,Error>{
        if bytes.len()>APPLICATION_INPUT_LIMIT{return Err(Error::Protocol);}
        struct Cursor<'a>{bytes:&'a[u8],offset:usize}
        impl<'a> Cursor<'a>{
            fn take(&mut self,count:usize)->Result<&'a[u8],Error>{let end=self.offset.checked_add(count).ok_or(Error::Protocol)?;
                let result=self.bytes.get(self.offset..end).ok_or(Error::Protocol)?;self.offset=end;Ok(result)}
            fn u32(&mut self)->Result<u32,Error>{Ok(u32::from_le_bytes(self.take(4)?.try_into().map_err(|_|Error::Protocol)?))}
            fn string(&mut self,limit:usize)->Result<String,Error>{let count=u16::from_le_bytes(self.take(2)?.try_into().map_err(|_|Error::Protocol)?)as usize;
                if count>limit{return Err(Error::Protocol);}Ok(std::str::from_utf8(self.take(count)?).map_err(|_|Error::Protocol)?.into())}
        }
        let mut c=Cursor{bytes,offset:0};let magic=c.take(8)?;
        let binary=if magic==BINARY_MAGIC{true}else if magic==MAGIC{false}else{return Err(Error::Protocol);};
        let nonce=c.take(32)?.try_into().map_err(|_|Error::Protocol)?;let uid=c.u32()?;
        let mut audit=[0;8];for value in &mut audit{*value=c.u32()?;}
        let budget_ms=c.u32()?;let length=c.take(1)?[0]as usize;
        if length>32||c.take(length)?!=env!("CARGO_PKG_VERSION").as_bytes()||uid==0||uid==u32::MAX||!(1..=5000).contains(&budget_ms){return Err(Error::Protocol);}
        let origin=match c.take(1)?[0]{1=>ApplicationOrigin::DeveloperId,2=>ApplicationOrigin::AppStore,_=>return Err(Error::Protocol)};
        let architecture=match c.take(1)?[0]{1=>SystemArchitecture::Arm64,2=>SystemArchitecture::X86_64,_=>return Err(Error::Protocol)};
        let team_id=c.string(10)?;let identifier=c.string(255)?;
        let(bundle_version,short_version,executable)=if binary{
            (None,None,Some(ExecutableBuild{version:c.string(64)?}))
        }else{(Some(c.string(64)?),Some(c.string(64)?),None)};
        let system=QualifiedSystem{version:c.string(64)?,build:c.string(32)?,architecture};
        let cdhash:[u8;20]=c.take(20)?.try_into().map_err(|_|Error::Protocol)?;if c.offset!=bytes.len(){return Err(Error::Protocol);}
        use std::fmt::Write;
        let mut hash=String::with_capacity(40);for b in cdhash{let _=write!(hash,"{b:02x}");}
        let policy=ApplicationPolicy::new(&ApplicationSigning{origin,team_id,identifier},
            &ApplicationBuild{bundle_version,short_version,executable,cdhashes:vec![hash],systems:vec![system.clone()]},&system,cdhash).map_err(|_|Error::Protocol)?;
        Ok(Self{nonce,audit,uid,budget_ms,policy})
    }
}
pub(in crate::proxy) fn application_reply(request:&ApplicationRequest,wire:&[u8],cdhash:Option<[u8;20]>)->Vec<u8>{
    let mut out=Vec::with_capacity(93);out.extend_from_slice(request.reply_magic());out.extend_from_slice(&request.nonce);
    out.extend_from_slice(&Sha256::digest(wire));out.push(u8::from(cdhash.is_none()));out.extend_from_slice(&cdhash.unwrap_or([0;20]));out
}
pub(super) fn decode_application_reply(bytes:&[u8],request:&ApplicationRequest,wire:&[u8])->Result<[u8;20],Error>{
    if bytes.len()!=93||&bytes[..8]!=request.reply_magic()||bytes[8..40]!=request.nonce||bytes[40..72]!=Sha256::digest(wire)[..]{return Err(Error::Protocol);}
    let hash:[u8;20]=bytes[73..93].try_into().map_err(|_|Error::Protocol)?;
    match bytes[72]{0 if hash==request.policy.cdhash=>Ok(hash),1 if hash==[0;20]=>Err(Error::Refused),_=>Err(Error::Protocol)}
}

#[cfg(test)]
mod tests{
    use super::*;
    fn fixture_request()->ApplicationRequest{ApplicationRequest{nonce:[9;32],audit:[1,2,3,4,5,6,7,8],uid:501,budget_ms:5000,policy:crate::proxy::application::tests::fixture()}}
    fn binary_request()->ApplicationRequest{ApplicationRequest{policy:crate::proxy::application::tests::binary_fixture(),..fixture_request()}}
    #[test]fn proxy_application_binary_worker_keeps_legacy_wire_and_separates_request_reply_forms(){
        let legacy=fixture_request();assert_eq!(&legacy.encode()[..8],MAGIC);assert_eq!(&application_reply(&legacy,&legacy.encode(),Some([7;20]))[..8],REPLY);
        let request=binary_request();let wire=request.encode();assert_eq!(&wire[..8],BINARY_MAGIC);assert!(ApplicationRequest::is_frame(&wire));
        let decoded=ApplicationRequest::decode(&wire).unwrap();assert_eq!(decoded.encode(),wire);assert_eq!(decoded.policy.digest(),request.policy.digest());
        assert_eq!(decoded.policy.binary.as_deref(),Some("1.2.3"));assert!(decoded.policy.bundle.is_empty()&&decoded.policy.short.is_empty());
        assert!(super::super::Request::decode(&wire).is_err());let reply=application_reply(&request,&wire,Some([7;20]));assert_eq!(&reply[..8],BINARY_REPLY);
        assert_eq!(decode_application_reply(&reply,&request,&wire),Ok([7;20]));assert_eq!(decode_application_reply(&application_reply(&request,&wire,None),&request,&wire),Err(Error::Refused));
        for magic in [MAGIC,b"MLVPCV01"]{let mut changed=wire.clone();changed[..8].copy_from_slice(magic);assert!(ApplicationRequest::decode(&changed).is_err());}
        let mut changed=legacy.encode();changed[..8].copy_from_slice(BINARY_MAGIC);assert!(ApplicationRequest::decode(&changed).is_err());
        let mut changed=reply.clone();changed[..8].copy_from_slice(REPLY);assert!(decode_application_reply(&changed,&request,&wire).is_err());
        assert!(decode_application_reply(&reply,&legacy,&legacy.encode()).is_err());
    }
    #[test]fn proxy_application_binary_worker_refuses_truncation_extra_fields_wrong_label_and_reply_binding(){
        let request=binary_request();let wire=request.encode();assert!(wire.len()<APPLICATION_INPUT_LIMIT);
        for length in 0..wire.len(){assert!(ApplicationRequest::decode(&wire[..length]).is_err());}
        let mut extra=wire.clone();extra.push(0);assert!(ApplicationRequest::decode(&extra).is_err());
        let mut invalid=binary_request();invalid.policy.binary=Some("a\ncommand".into());assert!(ApplicationRequest::decode(&invalid.encode()).is_err());
        invalid=binary_request();invalid.policy.origin=ApplicationOrigin::AppStore;assert!(ApplicationRequest::decode(&invalid.encode()).is_err());
        let reply=application_reply(&request,&wire,Some([7;20]));for index in [0,8,40,72,73]{let mut changed=reply.clone();changed[index]^=1;assert!(decode_application_reply(&changed,&request,&wire).is_err());}
        for length in 0..reply.len(){assert!(decode_application_reply(&reply[..length],&request,&wire).is_err());}
        let mut changed=wire;changed[44]^=1;assert!(decode_application_reply(&reply,&request,&changed).is_err());
    }
    #[test]fn proxy_application_worker_frames_roundtrip_without_helper_confusion(){
        let mut request=fixture_request();
        for origin in [ApplicationOrigin::DeveloperId,ApplicationOrigin::AppStore]{
            for architecture in [SystemArchitecture::Arm64,SystemArchitecture::X86_64]{
                request.policy.origin=origin;request.policy.architecture=architecture;
                let wire=request.encode();assert!(wire.len()<=APPLICATION_INPUT_LIMIT);let decoded=ApplicationRequest::decode(&wire).unwrap();
                assert_eq!(wire,decoded.encode());assert_eq!(request.policy.digest(),decoded.policy.digest());
                assert!(super::super::Request::decode(&wire).is_err());
            }
        }
    }
    #[test]fn proxy_application_worker_rejects_truncation_excess_bad_identity_and_version(){
        let request=fixture_request();let wire=request.encode();for length in 0..wire.len(){assert!(ApplicationRequest::decode(&wire[..length]).is_err());}
        let mut bad=wire.clone();bad.push(0);assert!(ApplicationRequest::decode(&bad).is_err());
        for index in [0,80]{let mut bad=wire.clone();bad[index]^=0xff;assert!(ApplicationRequest::decode(&bad).is_err());}
        for uid in [0,u32::MAX]{let mut bad=fixture_request();bad.uid=uid;assert!(ApplicationRequest::decode(&bad.encode()).is_err());}
        for budget_ms in [0,5001,u32::MAX]{let mut bad=fixture_request();bad.budget_ms=budget_ms;assert!(ApplicationRequest::decode(&bad.encode()).is_err());}
        let mut bad=wire;let kind=81+env!("CARGO_PKG_VERSION").len();bad[kind]=0;assert!(ApplicationRequest::decode(&bad).is_err());
        assert!(ApplicationRequest::decode(&vec![0;APPLICATION_INPUT_LIMIT+1]).is_err());
    }
    #[test]fn proxy_application_worker_replies_bind_frame_nonce_exact_hash_and_type(){
        let request=fixture_request();let wire=request.encode();let good=application_reply(&request,&wire,Some([7;20]));
        assert_eq!(decode_application_reply(&good,&request,&wire),Ok([7;20]));
        assert_eq!(decode_application_reply(&application_reply(&request,&wire,None),&request,&wire),Err(Error::Refused));
        for index in [0,8,40,72,73]{let mut bad=good.clone();bad[index]^=1;assert!(decode_application_reply(&bad,&request,&wire).is_err());}
        let mut bad=good.clone();bad[..8].copy_from_slice(b"MLVPRV01");assert!(decode_application_reply(&bad,&request,&wire).is_err());
        let mut changed=wire;changed[44]^=1;assert!(decode_application_reply(&good,&request,&changed).is_err());
        for length in 0..good.len(){assert!(decode_application_reply(&good[..length],&request,&changed).is_err());}
    }
}
