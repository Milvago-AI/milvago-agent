//! Filesystem source rules shared by the native Windows reader and portable tests.
//! A protected directory is not process attestation or an installed proxy permit.
#[derive(Clone,Copy)]
pub(crate) enum Access { Public, Private, Ancestor }
impl Access {
    pub(crate) fn permits(self,kind:u8,flags:u8,mask:u32,trusted:bool)->bool {
        // Inherit-only entries do not apply to this object. Ignoring denials
        // never makes an otherwise dangerous grant acceptable.
        if flags&8!=0 || matches!(kind,1|10) {return true;}
        if !matches!(kind,0|9) {return false;}
        let dangerous=match self {
            Self::Private=>u32::MAX,
            Self::Public=>0x10000000|0x40000000|0x000d0156,
            // Standard OS ancestors may allow creation of unrelated children.
            // Retained, non-delete-shared descendant handles keep our existing
            // chain nonempty. Replacing/deleting it or changing its ACL is not allowed.
            Self::Ancestor=>0x10000000|0x000d0040,
        };
        mask&dangerous==0 || trusted
    }
}

/// The installed agent owns its files as NetworkService, but only its service
/// SID may access them. OWNER_RIGHTS must remove the account's implicit DAC right.
pub(crate) struct ServiceAccess { owner_rights:bool }
#[derive(Clone,Copy)]
pub(crate) enum ServiceTrust { Administrator, Service, OwnerRights, Other }
impl ServiceAccess {
    pub(crate) fn new()->Self{Self{owner_rights:false}}
    pub(crate) fn permits(&mut self,kind:u8,flags:u8,mask:u32,trust:ServiceTrust)->bool{
        if flags&8!=0 || matches!(kind,1|10){return true;}
        if !matches!(kind,0|9){return false;}
        match trust{
            ServiceTrust::Administrator|ServiceTrust::Service=>true,
            ServiceTrust::OwnerRights=>{
                if mask&!0x20000!=0{return false;}
                if kind==0&&mask==0x20000{self.owner_rights=true;}
                true
            },
            ServiceTrust::Other=>mask==0,
        }
    }
    pub(crate) fn complete(&self)->bool{self.owner_rights}
}

/// Once commit has been attempted, an error does not prove the object still has
/// its temporary name. Never delete that handle on an uncertain commit result.
pub(crate) fn commit_prepared<T,E>(prepared:Result<T,E>,commit:impl FnOnce(T)->Result<(),E>,discard:impl FnOnce())->Result<(),E>{
    match prepared{Ok(value)=>commit(value),Err(error)=>{discard();Err(error)}}
}
pub(crate) struct DrivePath {pub drive:u16,pub names:Vec<Vec<u16>>}
impl DrivePath {
    pub(crate) fn parse(input:&[u16])->Option<Self> {
        if input.len()>32767 || input.iter().any(|c|*c==0) {return None;}
        let input=if input.starts_with(&[92,92,63,92]) {&input[4..]} else {input};
        let drive=*input.first()?;
        if !((65..=90).contains(&drive)||(97..=122).contains(&drive)) || input.get(1)!=Some(&58)
            || !input.get(2).is_some_and(|c|matches!(*c,47|92)) {return None;}
        let mut names=Vec::new();
        let tail=&input[3..];
        if !tail.is_empty() {
            let mut parts=tail.split(|c|matches!(*c,47|92)).peekable();
            while let Some(part)=parts.next() {
                if part.is_empty() && parts.peek().is_none() {break;}
                if !component(part) {return None;}
                names.push(part.to_vec());
                if names.len()>64 {return None;}
            }
        }
        Some(Self{drive:if drive>=97 {drive-32}else{drive},names})
    }
}
pub(crate) fn component(name:&[u16])->bool {
    !name.is_empty() && name.len()<=255 && name!=[46] && name!=[46,46]
        && !name.iter().any(|c|matches!(*c,0|47|58|92))
        && !name.last().is_some_and(|c|matches!(*c,32|46))
}
pub(crate) fn volume_root(path:&[u16])->Option<&[u16]> {
    let prefix:Vec<u16>="\\\\?\\Volume{".encode_utf16().collect();
    if path.len()<49 || path.len()>32767 || !path.starts_with(&prefix) || path[47]!=125 || path[48]!=92 || path.contains(&0) {return None;}
    for (index,unit) in path[11..47].iter().enumerate() {
        if matches!(index,8|13|18|23) {if *unit!=45{return None;}}
        else if !matches!(*unit,48..=57|65..=70|97..=102) {return None;}
    }
    Some(&path[..49])
}

#[cfg(test)]
mod tests {
    use super::*;
    fn path(value:&str)->Option<DrivePath>{DrivePath::parse(&value.encode_utf16().collect::<Vec<_>>())}
    #[test]
    fn windows_source_service_acl_accepts_only_its_service_and_administrators(){
        let mut access=ServiceAccess::new();
        assert!(access.permits(0,3,0x1f01ff,ServiceTrust::Administrator));
        assert!(access.permits(0,3,0x1f01ff,ServiceTrust::Service));
        assert!(access.permits(0,3,0x20000,ServiceTrust::OwnerRights));
        assert!(access.complete());
    }
    #[test]
    fn windows_source_service_acl_requires_effective_unconditional_owner_rights(){
        for (kind,flags,mask) in [(0,8,0x20000),(9,0,0x20000),(1,0,0x20000),(0,0,0)]{
            let mut access=ServiceAccess::new();assert!(access.permits(kind,flags,mask,ServiceTrust::OwnerRights));assert!(!access.complete());
        }
    }
    #[test]
    fn windows_source_service_acl_refuses_owner_write_dac_and_every_other_grant(){
        for bit in 0..32{
            let mut access=ServiceAccess::new();assert!(!access.permits(0,0,1<<bit,ServiceTrust::Other));
            if bit!=17{assert!(!access.permits(0,0,1<<bit,ServiceTrust::OwnerRights));}
        }
    }
    #[test]
    fn windows_source_service_acl_denials_do_not_hide_another_service_grant(){
        let mut access=ServiceAccess::new();
        assert!(access.permits(1,0,u32::MAX,ServiceTrust::Other));
        assert!(access.permits(10,0,u32::MAX,ServiceTrust::Other));
        assert!(!access.permits(0,0,0x120089,ServiceTrust::Other));
    }
    #[test]
    fn windows_source_service_acl_conditional_grants_cannot_expand_access(){
        let mut access=ServiceAccess::new();
        assert!(!access.permits(9,0,0x20000,ServiceTrust::Other));
        assert!(!access.permits(9,0,0x60000,ServiceTrust::OwnerRights));
        assert!(access.permits(9,0,0x1f01ff,ServiceTrust::Service));
    }
    #[test]
    fn windows_source_service_acl_unknown_effective_entries_are_closed(){
        for kind in [2,5,6,7,8,11,12,13,255]{
            assert!(!ServiceAccess::new().permits(kind,0,0,ServiceTrust::Administrator));
        }
    }
    #[test]
    fn windows_source_replace_error_after_effect_never_discards_committed_state(){
        use std::cell::Cell;
        let renamed=Cell::new(false);let deleted=Cell::new(false);
        assert!(commit_prepared(Ok(()),|()|{renamed.set(true);Err("late commit failure")},||deleted.set(true)).is_err());
        assert!(renamed.get());assert!(!deleted.get());
    }
    #[test]
    fn windows_source_replace_preparation_failure_discards_only_the_uncommitted_temporary(){
        use std::cell::Cell;
        let renamed=Cell::new(false);let deleted=Cell::new(false);
        assert!(commit_prepared(Err::<(),_>("write failure"),|()|{renamed.set(true);Ok(())},||deleted.set(true)).is_err());
        assert!(!renamed.get());assert!(deleted.get());
    }
    #[test]
    fn windows_source_replace_success_keeps_the_new_state(){
        use std::cell::Cell;
        let committed=Cell::new(false);
        commit_prepared(Ok::<_,()>(()),|()|{committed.set(true);Ok(())},||panic!("committed state discarded")).unwrap();
        assert!(committed.get());
    }
    #[test]
    fn windows_source_public_leaf_refuses_untrusted_writes_deletes_and_acl_changes() {
        for mask in [2,4,16,64,256,0x10000,0x40000,0x80000,0x10000000,0x40000000] {
            assert!(!Access::Public.permits(0,0,mask,false));assert!(Access::Public.permits(0,0,mask,true));
        }
        assert!(Access::Public.permits(0,0,0x120089,false));
    }
    #[test]
    fn windows_source_private_leaf_refuses_every_untrusted_grant() {
        for bit in 0..32 {assert!(!Access::Private.permits(0,0,1<<bit,false));}
        assert!(Access::Private.permits(0,0,0x1f01ff,true));
    }
    #[test]
    fn windows_source_ancestor_allows_child_creation_but_never_replacement_or_acl_control() {
        for mask in [2,4,16,256,0x40000000,0x120089] {assert!(Access::Ancestor.permits(0,0,mask,false));}
        for mask in [64,0x10000,0x40000,0x80000,0x10000000] {assert!(!Access::Ancestor.permits(0,0,mask,false));}
    }
    #[test]
    fn windows_source_conditional_grants_are_checked_as_unconditional() {
        for access in [Access::Public,Access::Private,Access::Ancestor] {
            assert!(!access.permits(9,0,0x40000,false));assert!(access.permits(9,0,0x40000,true));
        }
        assert!(Access::Public.permits(9,0,0x120089,false));
    }
    #[test]
    fn windows_source_denials_and_inherit_only_entries_do_not_conceal_live_grants() {
        assert!(Access::Private.permits(1,0,u32::MAX,false));assert!(Access::Private.permits(10,0,u32::MAX,false));
        assert!(Access::Private.permits(0,8,u32::MAX,false));assert!(!Access::Private.permits(0,2,1,false));
        assert!(!Access::Public.permits(0,16,0x40000,false));
    }
    #[test]
    fn windows_source_unknown_effective_ace_types_are_closed_even_for_privileged_trust() {
        for kind in [2,5,6,7,8,11,12,13,255] {for trusted in [false,true] {
            assert!(!Access::Ancestor.permits(kind,0,0,trusted));
        }}
    }
    #[test]
    fn windows_source_drive_paths_are_absolute_local_and_component_bounded() {
        let value=path("c:\\ProgramData\\Example\\state\\").unwrap();assert_eq!(value.drive,67);assert_eq!(value.names.len(),3);
        let extended=path("\\\\?\\C:\\ProgramData\\Example").unwrap();assert_eq!(extended.names.len(),2);
        assert!(path("C:\\").unwrap().names.is_empty());assert_eq!(path("C:/ProgramData/Example").unwrap().names.len(),2);
    }
    #[test]
    fn windows_source_device_unc_relative_dot_ads_and_empty_components_are_refused() {
        for value in ["","C:","C:state","\\state","\\\\server\\share\\state","\\\\.\\C:\\state","\\\\?\\UNC\\server\\share",
            "C:\\a\\..\\b","C:\\a\\.\\b","C:\\a\\\\b","C:\\a:stream","C:\\a ","C:\\a.","C:\\a\0b"] {
            assert!(path(value).is_none(),"unexpected local path: {value}");
        }
    }
    #[test]
    fn windows_source_unicode_names_preserve_code_units_without_utf8_roundtrip() {
        let input=[67,58,92,0x00e9,0xd800];let value=DrivePath::parse(&input).unwrap();assert_eq!(value.names,vec![vec![0x00e9,0xd800]]);
        assert!(!component(&[97,58,98]));assert!(!component(&vec![97;256]));
    }
    #[test]
    fn windows_source_path_depth_and_length_are_bounded_before_native_calls() {
        assert!(path(&format!("C:\\{}",vec!["a";64].join("\\"))).is_some());
        assert!(path(&format!("C:\\{}",vec!["a";65].join("\\"))).is_none());
        assert!(DrivePath::parse(&vec![97;32768]).is_none());
    }
    #[test]
    fn windows_source_volume_guid_names_keep_the_actual_volume_without_a_drive_alias() {
        let path:Vec<u16>="\\\\?\\Volume{11111111-2222-4333-8444-555555555555}\\ProgramData\\Example".encode_utf16().collect();
        let root=volume_root(&path).unwrap();assert_eq!(root.len(),49);assert_eq!(*root.last().unwrap(),92);
        assert!(volume_root(root).is_some());
    }
    #[test]
    fn windows_source_volume_guid_validation_refuses_remote_malformed_and_truncated_results() {
        for path in ["C:\\Example","\\\\?\\UNC\\server\\share","\\\\?\\Volume{11111111-2222-4333-8444-55555555555z}\\",
            "\\\\?\\Volume{111111112222-4333-8444-555555555555}\\","\\\\?\\Volume{11111111-2222-4333-8444-555555555555}",
            "\\\\?\\Volume{11111111-2222-4333-8444-555555555555}\\bad\0name"] {
            assert!(volume_root(&path.encode_utf16().collect::<Vec<_>>()).is_none());
        }
    }
}
