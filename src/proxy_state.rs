//! Durable proxy floors inside the existing encrypted installation state.
//! This record is never policy authority or an IPC-supplied grant.
use milvago_browser_agent::Timestamp;
use serde::{Deserialize,Serialize};

#[derive(Clone,Debug,PartialEq,Eq,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuthorityFloor{
    version:u8,
    installation:[u8;32],source:[u8;32],generation:u64,policy:u64,catalog:u64,
    policy_content:[u8;32],catalog_content:[u8;32],
    policy_issued:Timestamp,catalog_issued:Timestamp,
    policy_expires:Timestamp,catalog_expires:Timestamp,
    revoked_through:Option<u64>,
}
#[cfg(feature="portable-proxy")]
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(crate) enum Error{Format,IdentityChanged,Rollback,Equivocation}

impl AuthorityFloor{
    /// Called by the existing authenticated-refusal mutation before its save.
    /// Preserve the highest floor even if an inconsistent state reaches here.
    pub(crate) fn revoke_through(&mut self,generation:u64){
        self.generation=self.generation.max(generation);
        self.revoked_through=Some(self.revoked_through.map_or(self.generation,|old|old.max(self.generation)));
    }
    #[cfg(feature="portable-proxy")]
    pub(crate) fn generation(&self)->u64{self.generation}
    #[cfg(feature="portable-proxy")]
    pub(crate) fn has_refused(&self,generation:u64)->bool{self.revoked_through.is_some_and(|n|n>=generation)}
    #[cfg(feature="portable-proxy")]
    fn validate(&self)->Result<(),Error>{
        if self.version!=1||self.revoked_through.is_some_and(|n|n>self.generation){return Err(Error::Format);}Ok(())
    }
    #[cfg(feature="portable-proxy")]
    pub(crate) fn new(input:&crate::proxy::policy::InstalledInputs)->Self{
        let v=input.verified();Self{version:1,installation:v.installation_digest(),source:input.source_digest(),
            generation:v.authorization_generation(),policy:v.policy().revision,catalog:v.catalog().header.revision,
            policy_content:v.policy_content_digest(),catalog_content:v.catalog_content_digest(),
            policy_issued:v.policy().issued_at,catalog_issued:v.catalog().header.issued_at,
            policy_expires:v.policy().expires_at,catalog_expires:v.catalog().header.expires_at,revoked_through:None}
    }
    /// Comparative metadata from already verified documents. The original
    /// installation/source binding remains unchanged; this creates no inputs.
    #[cfg(feature="portable-proxy")]
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn observe_documents(&self,generation:u64,policy:u64,catalog:u64,policy_content:[u8;32],catalog_content:[u8;32],policy_issued:Timestamp,catalog_issued:Timestamp,policy_expires:Timestamp,catalog_expires:Timestamp)->Result<Self,Error>{
        let mut next=self.clone();next.generation=generation;next.policy=policy;next.catalog=catalog;
        next.policy_content=policy_content;next.catalog_content=catalog_content;next.policy_issued=policy_issued;next.catalog_issued=catalog_issued;
        next.policy_expires=policy_expires;next.catalog_expires=catalog_expires;
        self.advance(next)
    }
    #[cfg(feature="portable-proxy")]
    pub(crate) fn admits(&self,new:&Self)->Result<(),Error>{
        self.validate()?;new.validate()?;
        if self.installation!=new.installation||self.source!=new.source{return Err(Error::IdentityChanged);}
        if new.generation<self.generation||new.policy<self.policy||new.catalog<self.catalog
            ||new.policy_issued<self.policy_issued||new.catalog_issued<self.catalog_issued
            ||self.revoked_through.is_some_and(|n|new.generation<=n){return Err(Error::Rollback);}
        for (same,content,same_issue,expiry_backwards) in [
            (new.policy==self.policy,new.policy_content==self.policy_content,new.policy_issued==self.policy_issued,new.policy_expires<self.policy_expires),
            (new.catalog==self.catalog,new.catalog_content==self.catalog_content,new.catalog_issued==self.catalog_issued,new.catalog_expires<self.catalog_expires),
        ]{
            if same{
                if !content{return Err(Error::Equivocation);}
                if same_issue&&expiry_backwards{return Err(Error::Rollback);}
            }
        }
        Ok(())
    }
    #[cfg(feature="portable-proxy")]
    pub(crate) fn advance(&self,mut new:Self)->Result<Self,Error>{
        self.admits(&new)?;new.revoked_through=self.revoked_through;Ok(new)
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    fn floor()->AuthorityFloor{
        let issued=Timestamp::from_unix(1700000000,0).unwrap();let expires=issued+time::Duration::minutes(5);
        AuthorityFloor{version:1,installation:[1;32],source:[2;32],generation:5,policy:7,catalog:3,
            policy_content:[3;32],catalog_content:[4;32],policy_issued:issued,catalog_issued:issued,
            policy_expires:expires,catalog_expires:expires,revoked_through:None}
    }
    #[test]
    fn proxy_state_roundtrip_keeps_the_record_without_optional_proxy_code(){
        let mut state=crate::State::default();let absent=serde_json::to_value(&state).unwrap();assert!(absent.get("proxy_authority_floor").is_none());
        state.proxy_authority_floor=Some(floor());let raw=serde_json::to_vec(&state).unwrap();let restored:crate::State=serde_json::from_slice(&raw).unwrap();
        assert_eq!(restored.proxy_authority_floor,state.proxy_authority_floor);
        let old:crate::State=serde_json::from_value(absent).unwrap();assert!(old.proxy_authority_floor.is_none());
    }
    #[test]
    fn proxy_state_authenticated_refusal_burns_highest_floor_even_at_counter_exhaustion(){
        for generation in [4,5,u64::MAX]{
            let mut state=crate::State::default();state.authorization_generation=generation;state.proxy_authority_floor=Some(floor());
            crate::shadow::revoke_authorization(&mut state);
            let expected=5.max(generation);let floor=state.proxy_authority_floor.as_ref().unwrap();
            assert_eq!(floor.generation,expected);assert_eq!(floor.revoked_through,Some(expected));assert!(state.shadow_policy.is_none());
            let restored:crate::State=serde_json::from_slice(&serde_json::to_vec(&state).unwrap()).unwrap();assert_eq!(restored.proxy_authority_floor,state.proxy_authority_floor);
        }
    }
}
