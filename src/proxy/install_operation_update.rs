//! Retain the supervisor's original executable across the closed bin rename.
//! This proves continuity of that file, not the successor's code or activation.
use super::Error;
use crate::protected_unix::{self,Leaf,RetainedDirectoryPath};
use std::{cell::Cell,ffi::CString,fs::{File,Metadata},os::{fd::{AsRawFd,FromRawFd,IntoRawFd},unix::fs::MetadataExt},path::Path};

const ARCHIVE:&str=".release-bin.original";
type Stamp=(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64);
fn stamp(m:&Metadata)->Stamp{(m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.size(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
fn denied()->Error{Error::Preparation}
fn metadata(file:&File,directory:bool)->Result<Metadata,Error>{
    let m=protected_unix::acl_metadata(file).map_err(|_|denied())?;
    if m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o755
        ||if directory{!m.is_dir()}else{!m.is_file()||m.nlink()!=1}{return Err(denied());}Ok(m)
}
fn child(parent:&File,name:&str,directory:bool)->Result<Option<File>,Error>{
    let name=CString::new(name).map_err(|_|denied())?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_CLOEXEC|libc::O_NOFOLLOW|libc::O_NONBLOCK|if directory{libc::O_DIRECTORY}else{0})};
    if fd<0{
        return if std::io::Error::last_os_error().raw_os_error()==Some(libc::ENOENT){Ok(None)}else{Err(denied())};
    }
    let file=unsafe{File::from_raw_fd(fd)};metadata(&file,directory)?;Ok(Some(file))
}
fn absent(parent:&File,name:&str)->Result<bool,Error>{
    let name=CString::new(name).map_err(|_|denied())?;
    let mut value=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.as_raw_fd(),name.as_ptr(),value.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}==0{return Ok(false);}
    if std::io::Error::last_os_error().raw_os_error()==Some(libc::ENOENT){Ok(true)}else{Err(denied())}
}
fn close(file:File)->Result<(),Error>{if unsafe{libc::close(file.into_raw_fd())}==0{Ok(())}else{Err(Error::Cleanup)}}
struct Archive { directory: File, directory_stamp: Stamp, agent: File, agent_stamp: Stamp }
impl Archive {
    fn capture(directory: File, name: &str) -> Result<Self, Error> {
        let directory_stamp = stamp(&metadata(&directory, true)?);
        let agent = child(&directory, name, false)?.ok_or_else(denied)?;
        let agent_stamp = stamp(&metadata(&agent, false)?);
        Ok(Self { directory, directory_stamp, agent, agent_stamp })
    }
    fn check(&self, named: &File, name: &str) -> Result<(), Error> {
        if stamp(&metadata(named, true)?) != self.directory_stamp
            || stamp(&metadata(&self.directory, true)?) != self.directory_stamp
            || stamp(&metadata(&self.agent, false)?) != self.agent_stamp { return Err(denied()); }
        let agent = child(named, name, false)?.ok_or_else(denied)?;
        let checked = if stamp(&metadata(&agent, false)?) == self.agent_stamp { Ok(()) } else { Err(denied()) };
        checked.and(close(agent))
    }
    fn close(self) -> Result<(), Error> { close(self.agent).and(close(self.directory)) }
}
pub(super) struct Guard{
    archive:Option<Archive>,root:File,path:RetainedDirectoryPath,bin:File,original:Metadata,file:File,expected:Stamp,name:&'static str,failed:Cell<bool>,
}
impl Guard{
    #[cfg(target_os="macos")]
    pub(super) fn capture(executable:&Path)->Result<Self,Error>{
        let(edition,name)=match crate::extension_update::EDITION{
            "community"=>("community","milvago-browser-agent"),
            "commercial"=>("commercial","milvago-commercial-bridge"),_=>return Err(denied()),
        };
        Self::route_at(&Path::new("/Library/Application Support/Milvago").join(edition),executable,name,true)
    }
    pub(super) fn inspecting(&self) -> bool { self.archive.is_some() }
    #[cfg(test)]
    fn capture_at(root:&Path,executable:&Path,name:&'static str)->Result<Self,Error>{
        Self::route_at(root, executable, name, false)
    }
    fn route_at(root:&Path,executable:&Path,name:&'static str,inspect_archive:bool)->Result<Self,Error>{
        if executable!=root.join("bin").join(name){return Err(denied());}
        let path=RetainedDirectoryPath::open(root,false).map_err(|_|denied())?;
        let root=protected_unix::verify(root,Leaf::Directory{owner:0,private:false}).map_err(|_|denied())?;
        metadata(&root,true)?;path.check(&root).map_err(|_|denied())?;
        let archive = if absent(&root, ARCHIVE)? { None } else {
            if !inspect_archive { return Err(denied()); }
            Some(Archive::capture(child(&root, ARCHIVE, true)?.ok_or_else(denied)?, name)?)
        };
        let bin=child(&root,"bin",true)?.ok_or_else(denied)?;let original=metadata(&bin,true)?;
        let file=child(&bin,name,false)?.ok_or_else(denied)?;let expected=stamp(&metadata(&file,false)?);
        let value=Self{archive,root,path,bin,original,file,expected,name,failed:Cell::new(false)};value.check()?;Ok(value)
    }
    pub(super) fn check_launch(&self) -> Result<(), Error> {
        self.check()?;
        let checked = (|| {
            let bin = child(&self.root, "bin", true)?.ok_or_else(denied)?;
            let pinned = stamp(&metadata(&bin, true)?) == stamp(&self.original)
                && (self.inspecting() || absent(&self.root, ARCHIVE)?);
            close(bin)?;
            if !pinned { return Err(denied()); }
            self.check()
        })();
        if checked.is_err() { self.failed.set(true); }
        checked
    }
    fn check_inner(&self)->Result<(),Error>{
        self.path.check(&self.root).map_err(|_|denied())?;let root_before=stamp(&metadata(&self.root,true)?);
        let original=metadata(&self.bin,true)?;
        // Moving the directory can change its ctime. Its contents, ownership,
        // mode and object must stay fixed; the executable keeps its FULL stamp.
        let a=&self.original;let b=&original;
        if (a.dev(),a.ino(),a.mode(),a.uid(),a.gid(),a.nlink(),a.size(),a.mtime(),a.mtime_nsec())
            !=(b.dev(),b.ino(),b.mode(),b.uid(),b.gid(),b.nlink(),b.size(),b.mtime(),b.mtime_nsec())
            ||stamp(&metadata(&self.file,false)?)!=self.expected{return Err(denied());}
        let current=child(&self.root,"bin",true)?;let archived=child(&self.root,ARCHIVE,true)?;
        let same=|file:&File|->Result<bool,Error>{let m=metadata(file,true)?;Ok((m.dev(),m.ino())==(b.dev(),b.ino()))};
        let in_current=current.as_ref().map(same).transpose()?.unwrap_or(false);
        let in_archive=archived.as_ref().map(same).transpose()?.unwrap_or(false);
        if let Some(archive) = &self.archive {
            if !in_current || in_archive || stamp(b) != stamp(a) { return Err(denied()); }
            archive.check(archived.as_ref().ok_or_else(denied)?, self.name)?;
        } else if !(in_current&&archived.is_none()||in_archive&&!in_current){return Err(denied());}
        let named=child(&self.bin,self.name,false)?.ok_or_else(denied)?;
        let checked=if stamp(&metadata(&named,false)?)==self.expected&&stamp(&metadata(&self.file,false)?)==self.expected{Ok(())}else{Err(denied())};
        let closed=close(named);
        let current=current.map(close).transpose().map(|_|());let archived=archived.map(close).transpose().map(|_|());
        checked.and(closed).and(current).and(archived)?;
        self.path.check(&self.root).map_err(|_|denied())?;
        if stamp(&metadata(&self.root,true)?)!=root_before{return Err(denied());}Ok(())
    }
    pub(super) fn check(&self)->Result<(),Error>{
        if self.failed.get(){return Err(denied());}let result=self.check_inner();if result.is_err(){self.failed.set(true);}result
    }
    pub(super) fn close(self)->Result<(),Error>{
        let checked=self.check();let a=close(self.file);let b=close(self.bin);let c=close(self.root);let d=self.path.close().map_err(|_|Error::Cleanup);
        let archive = self.archive.map(Archive::close).transpose().map(|_| ());
        checked.and(a).and(b).and(c).and(d).and(archive)
    }
}

#[cfg(all(test,target_os="linux"))]
#[path="install_operation_update_tests.rs"]
mod tests;
