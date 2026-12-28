//! Linux export retains its existing schema and platform-specific authority.
#[cfg_attr(not(target_os = "linux"), allow(unused_imports))]
pub(crate) use crate::installation_binding::{Binding,LIMIT,origin};
#[cfg_attr(windows, allow(dead_code))]
pub(crate) const EXPORT_ROOT:&str="/var/lib/milvago-proxy";
#[cfg(test)]
use base64::{Engine as _,engine::general_purpose::STANDARD};

#[cfg(test)]mod tests{
    use super::*;
    pub(crate) fn fixture()->Binding{Binding{version:1,edition:"community".into(),installation_id:"11111111-2222-4333-8444-555555555555".into(),
        agent_uid:1000,agent_gid:1001,device_id:"66666666-7777-4888-8999-000000000000".into(),origin:"https://server.example.test".into(),
        organization_anchor:STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[91;32]).verifying_key().as_bytes())}}
    #[test]fn linux_proxy_binding_contains_only_public_fields(){
        let binding=fixture();binding.validate("community").unwrap();let value=serde_json::to_value(&binding).unwrap();
        let keys:std::collections::BTreeSet<_>=value.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys,std::collections::BTreeSet::from(["version","edition","installation_id","agent_uid","agent_gid","device_id","origin","organization_anchor"]));
        assert!(serde_json::to_vec(&binding).unwrap().len()<LIMIT);
    }
    #[test]fn linux_proxy_binding_refuses_unknown_or_secret_fields(){
        for name in ["credential","bootstrap_token","signing_key","update_public_key","home","policy"]{
            let mut value=serde_json::to_value(fixture()).unwrap();value[name]="unexpected".into();
            assert!(serde_json::from_value::<Binding>(value).is_err());
        }
    }
    #[test]fn linux_proxy_binding_requires_canonical_distinct_identities(){
        for value in ["","00000000-0000-0000-0000-000000000000","ffffffff-ffff-ffff-ffff-ffffffffffff","ABCDEFAB-2222-4333-8444-555555555555"]{
            let mut binding=fixture();binding.installation_id=value.into();assert!(binding.validate("community").is_err());
        }
        let mut binding=fixture();binding.installation_id=binding.device_id.clone();assert!(binding.validate("community").is_err());
    }
    #[test]fn linux_proxy_binding_requires_edition_and_nonroot_accounts(){
        assert!(fixture().validate("commercial").is_err());assert!(fixture().validate("unknown").is_err());
        for account in [0,u32::MAX]{for uid in [true,false]{let mut binding=fixture();if uid{binding.agent_uid=account}else{binding.agent_gid=account};assert!(binding.validate("community").is_err());}}
    }
    #[test]fn linux_proxy_binding_rejects_wrong_types_and_noncanonical_origins(){
        for name in ["agent_uid","agent_gid","version"]{let mut value=serde_json::to_value(fixture()).unwrap();value[name]="image/png".into();assert!(serde_json::from_value::<Binding>(value).is_err());}
        for value in ["https://SERVER.example.test","https://server.example.test/","https://user@server.example.test","https://server.example.test/?key=value",""]{
            let mut binding=fixture();binding.origin=value.into();assert!(binding.validate("community").is_err());
        }
    }
    #[test]fn linux_proxy_binding_enrollment_comparison_is_independent_of_new_candidate_id(){
        let original=fixture();let mut other=original.clone();other.installation_id="abcdefab-2222-4333-8444-555555555555".into();assert!(original.same_enrollment(&other));
        other.agent_gid+=1;assert!(!original.same_enrollment(&other));other=original.clone();other.device_id=other.installation_id.clone();assert!(!original.same_enrollment(&other));
    }
}
