//! Public fields shared by platform-specific installation anchors.
//! The document alone cannot establish a protected source or service identity.
use crate::Result;
use base64::{Engine as _,engine::general_purpose::STANDARD};
use serde::{Deserialize,Serialize};

pub(crate) const LIMIT:usize=4096;

#[derive(Clone,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Binding{
    pub(crate) version:u32,
    pub(crate) edition:String,
    pub(crate) installation_id:String,
    pub(crate) agent_uid:u32,
    pub(crate) agent_gid:u32,
    pub(crate) device_id:String,
    pub(crate) origin:String,
    pub(crate) organization_anchor:String,
}
fn identifier(value:&str)->bool{
    uuid::Uuid::parse_str(value).is_ok_and(|id|!id.is_nil()&&id!=uuid::Uuid::max()&&id.to_string()==value)
}
pub(crate) fn origin(value:&str)->Result<String>{
    if value.len()>2048{return Err("proxy installation origin exceeds limit".into());}
    Ok(crate::trusted_url(value)?.as_str().trim_end_matches('/').to_owned())
}
impl Binding{
    pub(crate) fn validate(&self,edition:&str)->Result<()>{
        if self.version!=1||!matches!(edition,"community"|"commercial")||self.edition!=edition
            ||!identifier(&self.installation_id)||!identifier(&self.device_id)||self.installation_id==self.device_id
            ||matches!(self.agent_uid,0|u32::MAX)||matches!(self.agent_gid,0|u32::MAX)
            ||self.organization_anchor.len()!=44||origin(&self.origin)?!=self.origin{
            return Err("proxy installation binding invalid".into());
        }
        let key:[u8;32]=STANDARD.decode(&self.organization_anchor)?.try_into().map_err(|_|"proxy installation key invalid")?;
        if STANDARD.encode(key)!=self.organization_anchor{return Err("proxy installation key is not canonical".into());}
        ed25519_dalek::VerifyingKey::from_bytes(&key)?;Ok(())
    }
    pub(crate) fn same_enrollment(&self,other:&Self)->bool{
        self.version==other.version&&self.edition==other.edition&&self.agent_uid==other.agent_uid&&self.agent_gid==other.agent_gid
            &&self.device_id==other.device_id&&self.origin==other.origin&&self.organization_anchor==other.organization_anchor
    }
}

