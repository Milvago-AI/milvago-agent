//! A macOS installation anchor has no browser-cache signing key.
//! Only the fixed root-owned reader can turn this document into proxy authority.
use crate::{Result,installation_binding::Binding as Enrollment};
use serde::{Deserialize,Serialize};

pub(crate) const LIMIT:usize=4096;
#[derive(Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding{
    pub(crate) schema:u32,
    pub(crate) platform:String,
    pub(crate) enrollment:Enrollment,
}
impl Binding{
    pub(crate) fn validate(&self,edition:&str)->Result<()>{
        if self.schema!=1||self.platform!="macos"{return Err("invalid macOS installation anchor".into());}
        self.enrollment.validate(edition)
    }
    pub(crate) fn parse(bytes:&[u8],edition:&str)->Result<Self>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err("macOS installation anchor exceeds bounds".into());}
        let value:Self=serde_json::from_slice(bytes)?;value.validate(edition)?;Ok(value)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    pub(crate) fn fixture()->Binding{
        Binding{schema:1,platform:"macos".into(),enrollment:Enrollment{version:1,edition:"community".into(),
            installation_id:"11111111-2222-4333-8444-555555555555".into(),agent_uid:1000,agent_gid:1001,
            device_id:"66666666-7777-4888-8999-000000000000".into(),origin:"https://server.example.test".into(),
            organization_anchor:STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[91;32]).verifying_key().as_bytes())}}
    }
    #[test]
    fn macos_binding_has_no_browser_key_or_private_material(){
        let value=serde_json::to_value(fixture()).unwrap();let object=value.as_object().unwrap();
        assert_eq!(object.keys().map(String::as_str).collect::<std::collections::BTreeSet<_>>(),std::collections::BTreeSet::from(["schema","platform","enrollment"]));
        let enrollment=object["enrollment"].as_object().unwrap();
        assert_eq!(enrollment.len(),8);assert!(!enrollment.contains_key("signing_key"));
        let bytes=serde_json::to_vec(&value).unwrap();Binding::parse(&bytes,"community").unwrap();
    }
    #[test]
    fn macos_binding_refuses_old_browser_and_linux_documents(){
        assert!(Binding::parse(&serde_json::to_vec(&fixture().enrollment).unwrap(),"community").is_err());
        let value=serde_json::json!({"installation":"11111111-2222-4333-8444-555555555555","edition":"community","origin":"https://server.example.test","organization_anchor":"x","signing_key":"x"});
        assert!(Binding::parse(&serde_json::to_vec(&value).unwrap(),"community").is_err());
        for platform in ["linux","windows","MacOS","macos\n",""]{
            let mut value=fixture();value.platform=platform.into();assert!(value.validate("community").is_err());
        }
    }
    #[test]
    fn macos_binding_rejects_wrong_schema_edition_and_service_accounts(){
        let mut value=fixture();value.schema=0;assert!(value.validate("community").is_err());
        assert!(fixture().validate("commercial").is_err());assert!(fixture().validate("unknown").is_err());
        for id in [0,u32::MAX]{for user in [true,false]{let mut value=fixture();if user{value.enrollment.agent_uid=id}else{value.enrollment.agent_gid=id};assert!(value.validate("community").is_err());}}
    }
    #[test]
    fn macos_binding_rejects_unknown_duplicate_and_mistyped_fields(){
        for field in ["credential","bootstrap_token","signing_key","path"]{
            let mut value=serde_json::to_value(fixture()).unwrap();value[field]=serde_json::json!("foreign");
            assert!(Binding::parse(&serde_json::to_vec(&value).unwrap(),"community").is_err());
            let mut value=serde_json::to_value(fixture()).unwrap();value["enrollment"][field]=serde_json::json!("foreign");
            assert!(Binding::parse(&serde_json::to_vec(&value).unwrap(),"community").is_err());
        }
        let text=serde_json::to_string(&fixture()).unwrap();
        for field in ["\"schema\":1,","\"platform\":\"macos\","]{
            assert!(Binding::parse(format!("{{{field}{}",&text[1..]).as_bytes(),"community").is_err());
        }
        for field in ["agent_uid","agent_gid","version"]{
            let mut value=serde_json::to_value(fixture()).unwrap();value["enrollment"][field]=serde_json::json!(true);
            assert!(Binding::parse(&serde_json::to_vec(&value).unwrap(),"community").is_err());
        }
    }
    #[test]
    fn macos_binding_refuses_malformed_and_oversized_input(){
        for value in [b"".as_slice(),b"null",b"[]",b"image/png",b"{"]{assert!(Binding::parse(value,"community").is_err());}
        assert!(Binding::parse(&vec![b' ';LIMIT+1],"community").is_err());
        let mut value=fixture();value.enrollment.origin.push('/');assert!(value.validate("community").is_err());
        let mut value=fixture();value.enrollment.device_id=value.enrollment.installation_id.clone();assert!(value.validate("community").is_err());
    }
}
