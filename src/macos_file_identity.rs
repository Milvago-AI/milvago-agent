//! Persistent APFS identity is separate from process-lifetime stat stamps.
use std::io;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
#[cfg_attr(any(target_os="macos",feature="portable-proxy"),derive(serde::Serialize,serde::Deserialize))]
#[cfg_attr(any(target_os="macos",feature="portable-proxy"),serde(deny_unknown_fields,try_from="IdentityFields"))]
pub(crate) struct PersistentIdentity{pub volume:[u8;16],pub inode:u64}
#[cfg_attr(any(target_os="macos",feature="portable-proxy"),derive(serde::Deserialize))]
#[cfg_attr(any(target_os="macos",feature="portable-proxy"),serde(deny_unknown_fields))]
struct IdentityFields{volume:[u8;16],inode:u64}
impl TryFrom<IdentityFields> for PersistentIdentity{
    type Error=&'static str;
    fn try_from(value:IdentityFields)->Result<Self,Self::Error>{
        if !(PersistentIdentity{volume:value.volume,inode:value.inode}).is_valid(){
            return Err("persistent macOS object identifier refused");
        }
        Ok(Self{volume:value.volume,inode:value.inode})
    }
}
impl PersistentIdentity{
    pub(crate) fn is_valid(self)->bool{self.volume!=[0;16]&&self.volume!=[255;16]&&self.inode!=0&&self.inode!=u64::MAX}
}
fn refused()->io::Error{io::Error::other("persistent macOS file identity unavailable")}

#[cfg(any(target_os="macos",all(test,feature="portable-proxy")))]
impl PersistentIdentity{
    pub(crate) fn of_file(file:&std::fs::File)->io::Result<Self>{capture(file)}
    // A caller may inspect a delegated child with fstatat without opening its
    // private contents. Bind that inode to the retained parent's actual volume;
    // never translate a device number through a process-global cache.
    pub(crate) fn on_same_volume(parent:&std::fs::File,device:u64,inode:u64)->io::Result<Self>{
        use std::os::unix::fs::MetadataExt;
        let stamp=|m:&std::fs::Metadata|(m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
        let before=crate::protected_unix::acl_metadata(parent)?;
        if !before.is_dir()||before.dev()!=device{return Err(refused());}
        let identity=capture(parent)?;
        if stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(parent)?){return Err(refused());}
        Self::try_from(IdentityFields{volume:identity.volume,inode}).map_err(|_|refused())
    }
}

// ATTR_VOL_CAPABILITIES precedes ATTR_VOL_UUID in a native attribute buffer.
// Parse bytes explicitly: packed kernel attribute buffers need not be aligned.
fn volume_attributes(bytes:&[u8])->io::Result<[u8;16]>{
    if bytes.len()!=52||u32::from_ne_bytes(bytes[..4].try_into().map_err(|_|refused())?)!=52{return Err(refused());}
    let format=u32::from_ne_bytes(bytes[4..8].try_into().map_err(|_|refused())?);
    let valid=u32::from_ne_bytes(bytes[20..24].try_into().map_err(|_|refused())?);
    if format&1==0||valid&1==0{return Err(refused());}
    let uuid:[u8;16]=bytes[36..52].try_into().map_err(|_|refused())?;
    if uuid==[0;16]||uuid==[255;16]{return Err(refused());}Ok(uuid)
}

#[cfg(target_os="macos")]
pub(crate) fn capture(file:&std::fs::File)->io::Result<PersistentIdentity>{
    use std::{os::{fd::{AsRawFd,FromRawFd,IntoRawFd},unix::{ffi::OsStrExt,fs::MetadataExt}},path::Path};
    let stamp=|m:&std::fs::Metadata|(m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
    let before=crate::protected_unix::acl_metadata(file)?;
    if before.ino()==0||before.ino()==u64::MAX||!before.is_file()&&!before.is_dir(){return Err(refused());}
    let mut fs=unsafe{std::mem::zeroed::<libc::statfs>()};
    if unsafe{libc::fstatfs(file.as_raw_fd(),&mut fs)}!=0{return Err(io::Error::last_os_error());}
    let terminated=|raw:&[libc::c_char]|->io::Result<Vec<u8>>{
        let end=raw.iter().position(|value|*value==0).ok_or_else(refused)?;
        if end==0{return Err(refused());}Ok(raw[..end].iter().map(|value|*value as u8).collect())
    };
    if terminated(&fs.f_fstypename)?!=b"apfs"||fs.f_flags&(libc::MNT_IGNORE_OWNERSHIP as u32)!=0{return Err(refused());}
    let mount=terminated(&fs.f_mntonname)?;
    let path=Path::new(std::ffi::OsStr::from_bytes(&mount));
    let root=if mount==b"/"{
        let raw=unsafe{libc::open(c"/".as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
        if raw<0{return Err(io::Error::last_os_error());}unsafe{std::fs::File::from_raw_fd(raw)}
    }else{
        crate::protected_unix::verify(path,crate::protected_unix::Leaf::Directory{owner:0,private:false})?
    };
    let root_before=crate::protected_unix::acl_metadata(&root)?;
    if !root_before.is_dir()||root_before.uid()!=0||root_before.mode()&0o6022!=0||root_before.dev()!=before.dev(){return Err(refused());}
    let mut requested=unsafe{std::mem::zeroed::<libc::attrlist>()};
    requested.bitmapcount=libc::ATTR_BIT_MAP_COUNT as u16;
    requested.volattr=libc::ATTR_VOL_INFO|libc::ATTR_VOL_CAPABILITIES|libc::ATTR_VOL_UUID;
    let mut bytes=[0u8;52];
    if unsafe{libc::fgetattrlist(root.as_raw_fd(),(&mut requested as *mut libc::attrlist).cast(),bytes.as_mut_ptr().cast(),bytes.len(),libc::FSOPT_REPORT_FULLSIZE)}!=0{
        return Err(io::Error::last_os_error());
    }
    let volume=volume_attributes(&bytes)?;
    let mut after_fs=unsafe{std::mem::zeroed::<libc::statfs>()};
    if unsafe{libc::fstatfs(file.as_raw_fd(),&mut after_fs)}!=0{return Err(io::Error::last_os_error());}
    if stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(file)?)
        ||stamp(&root_before)!=stamp(&crate::protected_unix::acl_metadata(&root)?)
        ||after_fs.f_type!=fs.f_type||after_fs.f_fssubtype!=fs.f_fssubtype||after_fs.f_flags!=fs.f_flags
        ||terminated(&after_fs.f_fstypename)?!=b"apfs"||terminated(&after_fs.f_mntonname)?!=mount{return Err(refused());}
    if unsafe{libc::close(root.into_raw_fd())}!=0{return Err(io::Error::last_os_error());}
    Ok(PersistentIdentity{volume,inode:before.ino()})
}

// Linux exercises the transactions, not the macOS volume API. Keep this
// explicit fixture namespace unavailable in every production Linux build.
#[cfg(all(test,not(target_os="macos"),feature="portable-proxy"))]
pub(crate) fn capture(file:&std::fs::File)->io::Result<PersistentIdentity>{
    use std::os::unix::fs::MetadataExt;
    let stamp=|m:&std::fs::Metadata|(m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec());
    let before=crate::protected_unix::acl_metadata(file)?;
    if !before.is_file()&&!before.is_dir(){return Err(refused());}
    let mut volume=[0;16];volume[..8].copy_from_slice(b"MVGTEST\0");volume[8..].copy_from_slice(&before.dev().to_be_bytes());
    let result=PersistentIdentity::try_from(IdentityFields{volume,inode:before.ino()}).map_err(|_|refused())?;
    if stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(file)?){return Err(refused());}Ok(result)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn attrs()->[u8;52]{
        let mut bytes=[0;52];bytes[..4].copy_from_slice(&52u32.to_ne_bytes());
        bytes[4..8].copy_from_slice(&1u32.to_ne_bytes());bytes[20..24].copy_from_slice(&1u32.to_ne_bytes());
        bytes[36..52].copy_from_slice(&[17;16]);bytes
    }
    #[test]fn macos_persistent_identity_decodes_full_uuid_and_capabilities(){assert_eq!(volume_attributes(&attrs()).unwrap(),[17;16]);}
    #[test]fn macos_persistent_identity_refuses_truncated_extended_and_false_lengths(){
        let bytes=attrs();for length in 0..52{assert!(volume_attributes(&bytes[..length]).is_err());}
        assert!(volume_attributes(&[0;53]).is_err());
        for size in [0,4,51,53,u32::MAX]{let mut bad=bytes;bad[..4].copy_from_slice(&size.to_ne_bytes());assert!(volume_attributes(&bad).is_err());}
    }
    #[test]fn macos_persistent_identity_requires_known_persistent_object_ids(){
        for offset in [4,20]{for bits in [0,2,4,u32::MAX-1]{let mut bad=attrs();bad[offset..offset+4].copy_from_slice(&bits.to_ne_bytes());assert!(volume_attributes(&bad).is_err());}}
    }
    #[test]fn macos_persistent_identity_refuses_missing_or_sentinel_volume_uuid(){
        for value in [0,255]{let mut bad=attrs();bad[36..52].fill(value);assert!(volume_attributes(&bad).is_err());}
    }
    #[test]fn macos_persistent_identity_never_truncates_the_volume_identifier(){
        let first=volume_attributes(&attrs()).unwrap();for index in 0..16{let mut next=attrs();next[36+index]^=1;assert_ne!(first,volume_attributes(&next).unwrap());}
    }
    #[test]fn macos_persistent_identity_accepts_unaligned_attribute_bytes(){
        let mut raw=[0;53];raw[1..].copy_from_slice(&attrs());assert_eq!(volume_attributes(&raw[1..]).unwrap(),[17;16]);
    }
    #[test]fn macos_persistent_identity_refuses_invalid_object_fields(){
        for(volume,inode)in [([0;16],1),([255;16],1),([17;16],0),([17;16],u64::MAX)]{
            assert!(PersistentIdentity::try_from(IdentityFields{volume,inode}).is_err());
        }
        assert_eq!(PersistentIdentity::try_from(IdentityFields{volume:[17;16],inode:1}).unwrap(),PersistentIdentity{volume:[17;16],inode:1});
    }
    #[cfg(feature="portable-proxy")]
    #[test]fn macos_persistent_identity_json_roundtrip_preserves_all_uuid_bytes(){
        let value=PersistentIdentity{volume:[17;16],inode:42};
        let raw=serde_json::to_vec(&value).unwrap();let decoded:PersistentIdentity=serde_json::from_slice(&raw).unwrap();assert_eq!(decoded,value);
        let json:serde_json::Value=serde_json::from_slice(&raw).unwrap();assert_eq!(json["volume"],serde_json::json!(vec![17;16]));assert!(json.get("device").is_none());
    }
    #[cfg(feature="portable-proxy")]
    #[test]fn macos_persistent_identity_json_refuses_legacy_malformed_and_ambiguous_fields(){
        use serde_json::json;
        let good=json!({"volume":vec![17;16],"inode":42});
        let mut cases=vec![json!({"device":1,"inode":42}),json!({"volume":{"type":"image"},"inode":42})];
        for volume in [json!(vec![17;15]),json!(vec![17;17]),json!(vec![256;16]),json!(vec![0;16]),json!(vec![255;16]),json!("image")]{let mut value=good.clone();value["volume"]=volume;cases.push(value);}
        for inode in [json!(0),json!(u64::MAX),json!(-1),json!(true),json!("42")]{let mut value=good.clone();value["inode"]=inode;cases.push(value);}
        let mut unknown=good.clone();unknown["device"]=json!(1);cases.push(unknown);
        for value in cases{assert!(serde_json::from_value::<PersistentIdentity>(value).is_err());}
        let raw=serde_json::to_string(&good).unwrap();let duplicate=raw.replacen('{',"{\"inode\":42,",1);
        assert!(serde_json::from_str::<PersistentIdentity>(&duplicate).is_err());
    }
}
