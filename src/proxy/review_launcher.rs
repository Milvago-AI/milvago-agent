//! One installed per-user launcher. Wake notifications carry no authority;
//! only the separately authenticated ReviewSession can receive request text.
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use std::{fs::File,io,os::unix::fs::MetadataExt,path::{Path,PathBuf},sync::atomic::{AtomicBool,Ordering}};
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use crate::protected_unix::{Leaf,verify};
static ATTEMPTED:AtomicBool=AtomicBool::new(false);

fn bundle_for(executable:&Path)->Option<PathBuf>{
    if executable.file_name()? != "milvago-macos-review" {return None;}
    let macos=executable.parent()?;if macos.file_name()? != "MacOS" {return None;}
    let contents=macos.parent()?;if contents.file_name()? != "Contents" {return None;}
    let bundle=contents.parent()?;if bundle.file_name()? != "Milvago Review.app" {return None;}
    Some(bundle.into())
}
fn same_file(left:&File,right:&File)->io::Result<bool>{
    let left=left.metadata()?;let right=right.metadata()?;
    Ok(left.dev()==right.dev()&&left.ino()==right.ino())
}

/// Fixed paths derived from this protected installed executable. This grants
/// no inspection rights and never accepts a caller-selected executable or UID.
#[cfg(target_os="macos")]
pub struct ReviewLauncher{
    executable:PathBuf,bundle:PathBuf,lock:PathBuf,uid:u32,
    user:super::review_user::Identity,
    executable_file:File,bundle_file:File,lease:File,
}
#[cfg(target_os="macos")]
impl ReviewLauncher{
    pub fn prepare()->io::Result<Self>{
        if ATTEMPTED.swap(true,Ordering::AcqRel){return Err(io::ErrorKind::AlreadyExists.into());}
        let uid=unsafe{libc::geteuid()};
        let pins=super::runtime::installed_for_client().map_err(|_|io::ErrorKind::PermissionDenied)?;
        if uid==0||uid==u32::MAX||uid!=unsafe{libc::getuid()}||uid==pins.service_uid(){return Err(io::ErrorKind::PermissionDenied.into());}
        let user=super::review_layout::installed(pins)?;
        let executable=std::env::current_exe()?;
        let bundle=bundle_for(&executable).ok_or(io::ErrorKind::InvalidInput)?;
        let executable_file=verify(&executable,Leaf::Executable)?;
        let bundle_file=verify(&bundle,Leaf::Directory{owner:0,private:false})?;
        let lock=super::review_layout::path(uid).join("launcher.lock");
        // All parent directories are root-owned. The user may lock this empty
        // file, but cannot replace it to create a second launcher generation.
        let lease=verify(&lock,Leaf::Regular{owner:uid,limit:1})?;
        let metadata=lease.metadata()?;
        if metadata.len()!=0||metadata.mode()&0o7777!=0o600{return Err(io::ErrorKind::PermissionDenied.into());}
        fs2::FileExt::try_lock_exclusive(&lease)?;
        let result=Self{executable,bundle,lock,uid,user,executable_file,bundle_file,lease};
        result.check()?;Ok(result)
    }
    pub fn bundle(&self)->&Path{&self.bundle}
    pub fn notification(&self)->String{format!("ai.milvago.{}.review-wake.{}",crate::extension_update::EDITION,self.uid)}
    pub fn check(&self)->io::Result<()>{
        if self.uid!=unsafe{libc::geteuid()}||self.uid!=unsafe{libc::getuid()}{return Err(io::ErrorKind::PermissionDenied.into());}
        let pins=super::runtime::installed_for_client().map_err(|_|io::ErrorKind::PermissionDenied)?;
        if super::review_layout::installed(pins)?!=self.user{return Err(io::ErrorKind::PermissionDenied.into());}
        let executable=verify(&self.executable,Leaf::Executable)?;
        let bundle=verify(&self.bundle,Leaf::Directory{owner:0,private:false})?;
        let lease=verify(&self.lock,Leaf::Regular{owner:self.uid,limit:1})?;
        let metadata=lease.metadata()?;
        if metadata.len()!=0||metadata.mode()&0o7777!=0o600||!same_file(&lease,&self.lease)?
            ||!same_file(&executable,&self.executable_file)?||!same_file(&bundle,&self.bundle_file)?{
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn proxy_review_launcher_only_derives_the_exact_installed_bundle_shape(){
        let base="/Applications/Milvago.app/Contents/Helpers/Milvago Review.app";
        let path=PathBuf::from(base).join("Contents/MacOS/milvago-macos-review");
        assert_eq!(bundle_for(&path),Some(base.into()));
        for path in ["/tmp/milvago-macos-review","/Applications/Other.app/Contents/MacOS/milvago-macos-review",
            "/Applications/Milvago Review.app/Contents/Resources/milvago-macos-review",
            "/Applications/Milvago Review.app/Contents/MacOS/other"]{
            assert!(bundle_for(Path::new(path)).is_none());
        }
    }
}
