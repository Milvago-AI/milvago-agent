//! Actual per-user data resources. Installed code and signed transport still
//! authenticate each Review; this filesystem witness never grants that right.
use super::{runtime::ClientPins,review_user::Identity,service_layout::{self,Kind}};
use crate::protected_unix::Directory;
use std::{io,path::{Path,PathBuf}};
pub(super) fn path(uid:u32)->PathBuf{Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join(Kind::Review.name(uid))}
pub(super) fn verify(public:&Directory,pins:&ClientPins,user:&Identity)->io::Result<()>{
    if user.uid()==pins.service_uid()||unsafe{libc::getuid()}!=user.uid()||unsafe{libc::geteuid()}!=user.uid()||unsafe{libc::getgid()}!=user.gid()||unsafe{libc::getegid()}!=user.gid(){return Err(io::ErrorKind::PermissionDenied.into());}
    service_layout::verify_for(public,pins.digest(),user.uid(),user.gid(),Kind::Review,Some(user.digest()))
}
#[cfg(target_os="macos")]
pub(super) fn installed(pins:&ClientPins)->io::Result<Identity>{
    let uid=unsafe{libc::geteuid()};let user=super::review_user::observe(uid).map_err(|_|io::ErrorKind::PermissionDenied)?;
    let root=Directory::open(path(uid).parent().ok_or(io::ErrorKind::PermissionDenied)?,0,false)?;verify(&root,pins,&user)?;
    if super::review_user::observe(uid).map_err(|_|io::ErrorKind::PermissionDenied)?!=user{return Err(io::ErrorKind::PermissionDenied.into());}Ok(user)
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]fn review_layout_contract_uid_names_are_closed_and_edition_scoped(){
        for uid in [1,501,2000,i32::MAX as u32]{let p=path(uid);assert_eq!(p.file_name().unwrap(),format!("review-{uid}").as_str());assert!(p.starts_with(Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION)));}
    }
    #[test]fn review_layout_contract_resource_shape_is_fixed_root_parents_and_user_leases(){
        let entries=service_layout::entries_for(Kind::Review,2000);assert_eq!(entries.len(),51);assert_eq!(entries.iter().filter(|e|e.directory).count(),33);assert_eq!(entries.iter().filter(|e|!e.directory).count(),18);
        assert!(entries.iter().enumerate().skip(1).all(|(index,e)|e.parent<index));assert_eq!(entries[0].name,"review-2000");assert_eq!(entries.iter().filter(|e|e.name=="scratch"&&e.delegated&&e.mode==0o700).count(),16);
    }
    #[test]fn review_layout_contract_service_receipt_bytes_do_not_gain_user_identity(){
        let value=service_layout::Receipt{schema:2,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),runtime:[7;32],uid:1000,gid:1001,nodes:(1..=53).map(|inode|service_layout::Node{volume:[17;16],inode}).collect(),identity:None};
        let bytes=serde_json::to_vec(&value).unwrap();assert!(!std::str::from_utf8(&bytes).unwrap().contains("identity"));service_layout::Receipt::parse(&bytes,[7;32],1000,1001).unwrap();assert!(service_layout::Receipt::parse_for(&bytes,[7;32],1000,1001,Kind::Review,Some([8;32])).is_err());
    }
    #[test]fn review_layout_contract_user_receipt_requires_exact_identity_and_rejects_cross_role(){
        let value=service_layout::Receipt{schema:2,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),runtime:[7;32],uid:2000,gid:2001,nodes:(1..=51).map(|inode|service_layout::Node{volume:[17;16],inode}).collect(),identity:Some([8;32])};
        let bytes=serde_json::to_vec(&value).unwrap();service_layout::Receipt::parse_for(&bytes,[7;32],2000,2001,Kind::Review,Some([8;32])).unwrap();assert!(service_layout::Receipt::parse_for(&bytes,[7;32],2000,2001,Kind::Review,Some([9;32])).is_err());assert!(service_layout::Receipt::parse(&bytes,[7;32],2000,2001).is_err());
    }
}
