//! Retain a protected directory's ancestry instead of reopening it at each guard.
//! Every check still observes current ACLs and no-follow directory entries.
use super::*;
use std::path::PathBuf;

struct Anchor { file: File, object: (u64,u64) }
pub(crate) struct RetainedDirectoryPath {
    path: PathBuf, private: bool, names: Vec<CString>, anchors: Vec<Anchor>,
}
impl RetainedDirectoryPath {
    pub(crate) fn open(path:&Path,private:bool)->io::Result<Self>{
        if !path.is_absolute() || path.as_os_str().as_bytes().len()>4096{return Err(refused());}
        let parts:Vec<_>=path.components().collect();
        if !(2..=64).contains(&parts.len()) || parts[0]!=Component::RootDir{return Err(refused());}
        let names=parts[1..].iter().map(|part|match part{
            Component::Normal(name)=>CString::new(name.as_bytes()).map_err(|_|refused()),
            _=>Err(refused()),
        }).collect::<io::Result<Vec<_>>>()?;
        Self::descend(File::open("/")?,path.to_owned(),private,names)
    }
    fn descend(root:File,path:PathBuf,private:bool,names:Vec<CString>)->io::Result<Self>{
        if names.is_empty()||names.len()>63{return Err(refused());}
        let metadata=root.metadata()?;
        let mut result=Self{path,private,names,anchors:vec![Anchor{file:root,object:(metadata.dev(),metadata.ino())}]};
        for name in &result.names{
            let parent=result.anchors.last().ok_or_else(refused)?;
            let before=acl_metadata(&parent.file)?;
            if !before.is_dir()||before.uid()!=0||before.mode()&0o6022!=0
                ||(before.dev(),before.ino())!=parent.object{return Err(refused());}
            let raw=unsafe{libc::openat(parent.file.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
            if raw<0{return Err(io::Error::last_os_error());}
            let file=unsafe{File::from_raw_fd(raw)};let metadata=file.metadata()?;
            result.anchors.push(Anchor{file,object:(metadata.dev(),metadata.ino())});
        }
        result.check_chain()?;Ok(result)
    }
    pub(crate) fn matches(&self,path:&Path,private:bool)->bool{self.path==path&&self.private==private}
    fn check_chain(&self)->io::Result<()>{
        for(index,anchor)in self.anchors.iter().enumerate(){
            let before=anchor.file.metadata()?;
            if !before.is_dir()||before.uid()!=0||before.mode()&0o6022!=0
                ||index+1==self.anchors.len()&&self.private&&before.mode()&0o077!=0
                ||(before.dev(),before.ino())!=anchor.object{return Err(refused());}
            acl_deny_only(anchor.file.as_raw_fd())?;
            if index>0{
                let mut named=std::mem::MaybeUninit::<libc::stat>::uninit();
                if unsafe{libc::fstatat(self.anchors[index-1].file.as_raw_fd(),self.names[index-1].as_ptr(),named.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(io::Error::last_os_error());}
                let named=unsafe{named.assume_init()};
                if (before.dev(),before.ino(),before.mode(),before.uid(),before.gid(),before.nlink(),before.size())
                    !=(named.st_dev as u64,named.st_ino as u64,named.st_mode as u32,named.st_uid,named.st_gid,named.st_nlink as u64,named.st_size as u64){return Err(refused());}
            }
            // Bracket both ACL and named-entry observations with the full live
            // stamp. No cached timestamp is used as an ACL authorization.
            if identity(&before)!=identity(&anchor.file.metadata()?){return Err(refused());}
        }
        Ok(())
    }
    pub(crate) fn check(&self,expected:&File)->io::Result<()>{
        self.check_chain()?;
        let leaf=self.anchors.last().ok_or_else(refused)?;
        if identity(&leaf.file.metadata()?)!=identity(&expected.metadata()?){return Err(refused());}Ok(())
    }
    pub(crate) fn close(self)->io::Result<()>{
        let mut result=Ok(());
        for anchor in self.anchors.into_iter().rev(){
            let closed=if unsafe{libc::close(anchor.file.into_raw_fd())}==0{Ok(())}else{Err(io::Error::last_os_error())};
            result=result.and(closed);
        }
        result
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use std::os::unix::fs::{PermissionsExt,symlink};
    fn fixture()->(tempfile::TempDir,RetainedDirectoryPath,File){
        let root=tempfile::Builder::new().prefix("retained-path-").tempdir().unwrap();
        std::fs::set_permissions(root.path(),std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::create_dir(root.path().join("ancestor")).unwrap();
        std::fs::set_permissions(root.path().join("ancestor"),std::fs::Permissions::from_mode(0o755)).unwrap();
        let leaf=root.path().join("ancestor/leaf");std::fs::create_dir(&leaf).unwrap();
        std::fs::set_permissions(&leaf,std::fs::Permissions::from_mode(0o700)).unwrap();
        let guard=RetainedDirectoryPath::descend(File::open(root.path()).unwrap(),leaf.clone(),true,vec![c"ancestor".to_owned(),c"leaf".to_owned()]).unwrap();
        (root,guard,File::open(leaf).unwrap())
    }
    #[test]fn retained_directory_path_keeps_current_acl_and_names_after_legitimate_children_change(){
        let(root,guard,leaf)=fixture();guard.check(&leaf).unwrap();
        std::fs::write(root.path().join("ancestor/leaf/child"),b"synthetic").unwrap();
        guard.check(&leaf).unwrap();assert!(guard.matches(&root.path().join("ancestor/leaf"),true));guard.close().unwrap();
    }
    #[test]fn retained_directory_path_refuses_replaced_ancestor_even_with_an_open_original_leaf(){
        let(root,guard,leaf)=fixture();std::fs::rename(root.path().join("ancestor"),root.path().join("old")).unwrap();
        std::fs::create_dir(root.path().join("ancestor")).unwrap();assert!(guard.check(&leaf).is_err());guard.close().unwrap();
    }
    #[test]fn retained_directory_path_refuses_symlink_ancestor_instead_of_following_the_original(){
        let(root,guard,leaf)=fixture();std::fs::rename(root.path().join("ancestor"),root.path().join("old")).unwrap();
        symlink("old",root.path().join("ancestor")).unwrap();assert!(guard.check(&leaf).is_err());guard.close().unwrap();
    }
    #[test]fn retained_directory_path_rechecks_unsafe_ancestor_and_private_leaf_modes(){
        for name in ["ancestor","ancestor/leaf"]{
            let(root,guard,leaf)=fixture();std::fs::set_permissions(root.path().join(name),std::fs::Permissions::from_mode(0o777)).unwrap();
            assert!(guard.check(&leaf).is_err());guard.close().unwrap();
        }
    }
    #[test]fn retained_directory_path_never_adopts_a_different_expected_leaf(){
        let(root,guard,leaf)=fixture();std::fs::create_dir(root.path().join("other")).unwrap();
        assert!(guard.check(&File::open(root.path().join("other")).unwrap()).is_err());guard.check(&leaf).unwrap();guard.close().unwrap();
    }
    #[test]fn retained_directory_path_rejects_unbounded_or_nonabsolute_paths(){
        for path in ["".to_owned(),"/".to_owned(),"relative".to_owned(),"/../etc".to_owned(),format!("/{}","part/".repeat(64))]{
            assert!(RetainedDirectoryPath::open(Path::new(&path),true).is_err());
        }
    }
}
