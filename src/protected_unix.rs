//! Verified installed Unix paths and bounded private child operations.
//! Never provisions or repairs an installation.
//! Ancestors belong to root; the leaf may be delegated to a service identity.
use std::{
    ffi::{CStr,CString},
    fs::{File, Metadata},
    io::{self,Read,Write},
    os::{fd::{AsRawFd, FromRawFd, IntoRawFd}, unix::{ffi::OsStrExt, fs::{FileTypeExt,MetadataExt}}},
    path::{Component, Path},
};

#[cfg(all(target_os = "linux", feature = "hybrid-channel"))]
#[path = "systemd_credential.rs"]
pub(crate) mod systemd_credential;

#[path="protected_unix_path.rs"]
mod retained_path;
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
pub(crate) use retained_path::RetainedDirectoryPath;

#[derive(Clone,Copy)]
pub(crate) enum Leaf {
    Executable,
    Directory { owner: u32, private: bool },
    Regular { owner: u32, limit: usize },
}

fn refused() -> io::Error { io::Error::other("installed path is not protected") }

/// The returned descriptor keeps the verified leaf open. This is a path check,
/// not process attestation or permission to execute arbitrary installed files.
pub(crate) fn verify(path: &Path, leaf: Leaf) -> io::Result<File> {
    if !path.is_absolute() || path.as_os_str().as_bytes().len() > 4096 { return Err(refused()); }
    let parts: Vec<_> = path.components().collect();
    if !(2..=64).contains(&parts.len()) || parts[0] != Component::RootDir { return Err(refused()); }
    let names: Vec<_> = parts[1..].iter().map(|part| match part {
        Component::Normal(name) => Ok(*name), _ => Err(refused()),
    }).collect::<io::Result<_>>()?;
    walk(File::open("/")?, &names, leaf, 0)
}

fn identity(m: &Metadata) -> (u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64) {
    (m.dev(),m.ino(),m.mode(),m.uid(),m.gid(),m.nlink(),m.size(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())
}
pub(crate) fn acl_metadata(file:&File)->io::Result<Metadata>{
    let before=file.metadata()?;acl_deny_only(file.as_raw_fd())?;let after=file.metadata()?;
    if identity(&before)!=identity(&after){return Err(refused());}Ok(after)
}

fn walk(mut file: File, names: &[&std::ffi::OsStr], leaf: Leaf, ancestor_owner: u32) -> io::Result<File> {
    for index in 0..=names.len() {
        let last = index == names.len();
        if index > 0 {
            let name = CString::new(names[index-1].as_bytes()).map_err(|_| refused())?;
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK
                | if last && matches!(leaf, Leaf::Executable|Leaf::Regular{..}) { 0 } else { libc::O_DIRECTORY };
            let descriptor = unsafe { libc::openat(file.as_raw_fd(), name.as_ptr(), flags) };
            if descriptor < 0 { return Err(io::Error::last_os_error()); }
            file = unsafe { File::from_raw_fd(descriptor) };
        }
        let before = file.metadata()?;
        let owner = match leaf { Leaf::Directory{owner,..}|Leaf::Regular{owner,..} if last => owner, _ => ancestor_owner };
        if owner == u32::MAX || before.uid() != owner || before.mode() & 0o022 != 0 { return Err(refused()); }
        match leaf {
            Leaf::Executable if last => {
                if !before.is_file() || before.nlink()!=1 || before.mode()&0o6000!=0 || before.mode()&0o111==0 { return Err(refused()); }
            }
            Leaf::Regular{owner,limit} if last => regular_metadata(&before,owner,limit)?,
            _ if !before.is_dir() => return Err(refused()),
            Leaf::Directory{private:true,..} if last && before.mode()&0o077!=0 => return Err(refused()),
            _ => {},
        }
        acl_deny_only(file.as_raw_fd())?;
        if identity(&before) != identity(&file.metadata()?) { return Err(refused()); }
    }
    Ok(file)
}

fn regular_metadata(meta:&Metadata,owner:u32,limit:usize)->io::Result<()>{
    bounded_metadata(meta,owner,limit,1024*1024,false)
}

fn bounded_metadata(meta:&Metadata,owner:u32,limit:usize,maximum:usize,private:bool)->io::Result<()>{
    if owner==u32::MAX||limit==0||limit>maximum||!meta.is_file()||meta.uid()!=owner||meta.nlink()!=1
        ||meta.mode()&0o6022!=0||meta.len()>limit as u64||private&&meta.mode()&0o077!=0{return Err(refused());}
    Ok(())
}

/// Read from the verified descriptor, with a second ownership/ACL check around
/// the bounded read. No pathname is reopened after validation.
pub(crate) fn read_regular(path:&Path,owner:u32,limit:usize)->io::Result<Vec<u8>>{
    let file=verify(path,Leaf::Regular{owner,limit})?;
    read_verified(file,owner,limit)
}

fn read_verified(mut file:File,owner:u32,limit:usize)->io::Result<Vec<u8>>{
    read_bounded(&mut file,owner,limit,1024*1024,false)
}

fn read_bounded(file:&mut File,owner:u32,limit:usize,maximum:usize,private:bool)->io::Result<Vec<u8>>{
    let before=file.metadata()?;bounded_metadata(&before,owner,limit,maximum,private)?;acl_deny_only(file.as_raw_fd())?;
    if identity(&before)!=identity(&file.metadata()?){return Err(refused());}
    let mut bytes=Vec::new();(&mut *file).take(limit as u64+1).read_to_end(&mut bytes)?;
    acl_deny_only(file.as_raw_fd())?;
    let after=file.metadata()?;bounded_metadata(&after,owner,limit,maximum,private)?;
    if bytes.len()>limit||bytes.len() as u64!=before.len()||identity(&before)!=identity(&after){return Err(refused());}
    Ok(bytes)
}

/// Retain the verified directory for every child open. Installed state reads
/// must not validate one directory and later reopen children through its path.
pub(crate) struct Directory { file:File, owner:u32, private:bool }
#[derive(Clone,Copy,PartialEq,Eq)]
pub(crate) struct SocketIdentity{device:u64,inode:u64}
impl SocketIdentity{pub(crate) fn observed(self)->[u64;2]{[self.device,self.inode]}}
const STATE_TEMP:&str=".proxy-state.tmp";
impl Directory {
    pub(crate) fn close(self)->io::Result<()>{
        // Never retry close: an error may already have consumed the descriptor.
        if unsafe{libc::close(self.file.into_raw_fd())}!=0{return Err(io::Error::last_os_error());}Ok(())
    }
    pub(crate) fn open(path:&Path,owner:u32,private:bool)->io::Result<Self>{
        Self::from_file(verify(path,Leaf::Directory{owner,private})?,owner,private)
    }
    pub(crate) fn object_identity(&self)->io::Result<(u64,u64)>{
        let before=self.file.metadata()?;self.validate()?;let after=self.file.metadata()?;
        if identity(&before)!=identity(&after){return Err(refused());}
        Ok((after.dev(),after.ino()))
    }
    #[cfg(any(target_os="macos",all(test,feature="portable-proxy")))]
    pub(crate) fn persistent_identity(&self)->io::Result<crate::macos_file_identity::PersistentIdentity>{
        let before=self.file.metadata()?;self.validate()?;
        let value=crate::macos_file_identity::capture(&self.file)?;
        self.validate()?;
        if identity(&before)!=identity(&self.file.metadata()?){return Err(refused());}Ok(value)
    }
    pub(crate) fn group_id(&self)->io::Result<u32>{
        let before=self.file.metadata()?;self.validate()?;let after=self.file.metadata()?;
        if identity(&before)!=identity(&after){return Err(refused());}Ok(after.gid())
    }
    pub(crate) fn metadata(&self)->io::Result<Metadata>{
        let before=self.file.metadata()?;self.validate()?;let after=self.file.metadata()?;
        if identity(&before)!=identity(&after){return Err(refused());}Ok(after)
    }
    pub(crate) fn service_slot_lock(&self,owner:u32,group:u32)->io::Result<File>{
        // This fixed installer-created leaf has a different owner from its
        // Root-owned slot. Ordinary protected-file ownership stays unchanged.
        self.delegated_lease("service.lock",owner,group)
    }
    pub(crate) fn review_slot_lock(&self,name:&str,owner:u32,group:u32)->io::Result<File>{
        if !matches!(name,"launcher.lock"|"ui.lock"|"review.lock"){return Err(refused());}
        self.delegated_lease(name,owner,group)
    }
    fn delegated_lease(&self,name:&str,owner:u32,group:u32)->io::Result<File>{
        if self.owner!=0||owner==0||owner>i32::MAX as u32||group==0||group>i32::MAX as u32{return Err(refused());}
        let file=self.child(name,false)?;let before=file.metadata()?;
        bounded_metadata(&before,owner,1,1,true)?;acl_deny_only(file.as_raw_fd())?;
        if before.gid()!=group||before.mode()&0o7777!=0o600||before.len()!=0||identity(&before)!=identity(&file.metadata()?){return Err(refused());}
        self.validate()?;Ok(file)
    }
    fn from_file(file:File,owner:u32,private:bool)->io::Result<Self>{
        let result=Self{file,owner,private};result.validate()?;Ok(result)
    }
    fn validate(&self)->io::Result<()>{
        let before=self.file.metadata()?;
        if self.owner==u32::MAX||!before.is_dir()||before.uid()!=self.owner||before.mode()&0o6022!=0
            ||self.private&&before.mode()&0o077!=0{return Err(refused());}
        acl_deny_only(self.file.as_raw_fd())?;
        if identity(&before)!=identity(&self.file.metadata()?){return Err(refused());}Ok(())
    }
    fn child(&self,name:&str,directory:bool)->io::Result<File>{
        self.child_mode(name,directory,false)
    }
    fn leaf_name(name:&str)->io::Result<CString>{
        if name.is_empty()||name.len()>64||!name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"-._".contains(&b))
            ||matches!(name,"."|".."){return Err(refused());}
        CString::new(name).map_err(|_|refused())
    }
    pub(crate) fn require_absent(&self,name:&str)->io::Result<()>{
        let name=Self::leaf_name(name)?;
        self.validate()?;
        let mut metadata=std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe{libc::fstatat(self.file.as_raw_fd(),name.as_ptr(),metadata.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}==0{
            return Err(refused());
        }
        let error=io::Error::last_os_error();
        if error.kind()!=io::ErrorKind::NotFound{return Err(error);}
        self.validate()
    }
    fn child_mode(&self,name:&str,directory:bool,write:bool)->io::Result<File>{
        let name=Self::leaf_name(name)?;
        self.validate()?;
        let flags=(if write{libc::O_RDWR}else{libc::O_RDONLY})|libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK|if directory{libc::O_DIRECTORY}else{0};
        let descriptor=unsafe{libc::openat(self.file.as_raw_fd(),name.as_ptr(),flags)};
        if descriptor<0{return Err(io::Error::last_os_error());}
        let file=unsafe{File::from_raw_fd(descriptor)};self.validate()?;Ok(file)
    }
    pub(crate) fn directory(&self,name:&str,owner:u32,private:bool)->io::Result<Self>{
        Self::from_file(self.child(name,true)?,owner,private)
    }
    pub(crate) fn open_regular(&self,name:&str,limit:usize,private:bool)->io::Result<File>{
        self.regular_mode(name,limit,private,false)
    }
    // The campaign worker accepts one fixed service-owned package, independent
    // of the much smaller state document limit. Only a verified copy leaves it.
    #[cfg(any(target_os="macos",all(test,unix)))]
    pub(crate) fn staged_update_package(&self, size: u64) -> io::Result<File> {
        const MAX: usize = 128 * 1024 * 1024;
        if !self.private || self.owner == 0 || size == 0 || size > MAX as u64 { return Err(refused()); }
        let file = self.child("update-package.pkg", false)?;
        let before = acl_metadata(&file)?;
        bounded_metadata(&before, self.owner, size as usize, MAX, true)?;
        if before.mode() & 0o7777 != 0o600 || before.len() != size || identity(&before) != identity(&file.metadata()?) { return Err(refused()); }
        self.validate()?;
        Ok(file)
    }
    pub(crate) fn installed_executable(&self,name:&str)->io::Result<File>{
        if self.owner!=0||self.private||!matches!(name,"milvago-browser-agent"|"milvago-commercial-bridge"|"milvago-code-verifier"){return Err(refused());}
        let file=self.child(name,false)?;let before=acl_metadata(&file)?;
        if !before.is_file()||before.uid()!=0||before.gid()!=0||before.nlink()!=1||before.mode()&0o7777!=0o755||!(33..=128*1024*1024).contains(&before.len())
            ||identity(&before)!=identity(&file.metadata()?){return Err(refused());}self.validate()?;Ok(file)
    }
    pub(crate) fn provisioned_binary(&self,name:&str)->io::Result<File>{
        if self.owner!=0||!self.private||!matches!(name,"milvago-browser-agent"|"milvago-commercial-bridge"|"milvago-code-verifier"){return Err(refused());}
        let file=self.child(name,false)?;let before=acl_metadata(&file)?;
        if !before.is_file()||before.uid()!=0||before.gid()!=0||before.nlink()!=1||before.mode()&0o7777!=0o600||!(33..=128*1024*1024).contains(&before.len())
            ||identity(&before)!=identity(&file.metadata()?){return Err(refused());}self.validate()?;Ok(file)
    }
    pub(crate) fn open_regular_update(&self,name:&str,limit:usize,private:bool)->io::Result<File>{
        if !self.private||self.owner!=unsafe{libc::geteuid()}{return Err(refused());}
        self.regular_mode(name,limit,private,true)
    }
    #[cfg(any(target_os="macos",all(test,unix)))]
    pub(crate) fn tls_policy_input(&self,group:u32,write:bool)->io::Result<File>{
        // This single Root-owned data inlet intentionally delegates group write.
        // It must never weaken the ordinary protected-file predicate.
        self.validate()?;
        if self.owner!=0||group==0||group>i32::MAX as u32{return Err(refused());}
        let flags=(if write{libc::O_WRONLY}else{libc::O_RDONLY})|libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK;
        let raw=unsafe{libc::openat(self.file.as_raw_fd(),c"tls-policy.request.json".as_ptr(),flags)};
        if raw<0{return Err(io::Error::last_os_error());}let file=unsafe{File::from_raw_fd(raw)};let before=file.metadata()?;
        if !before.is_file()||before.uid()!=0||before.gid()!=group||before.nlink()!=1||before.mode()&0o7777!=0o620||before.len()>2*1024*1024{return Err(refused());}
        acl_deny_only(file.as_raw_fd())?;
        if identity(&before)!=identity(&file.metadata()?){return Err(refused());}self.validate()?;Ok(file)
    }
    fn regular_mode(&self,name:&str,limit:usize,private:bool,write:bool)->io::Result<File>{
        let file=self.child_mode(name,false,write)?;
        let before=file.metadata()?;bounded_metadata(&before,self.owner,limit,crate::STATE_LIMIT,private)?;
        acl_deny_only(file.as_raw_fd())?;
        if identity(&before)!=identity(&file.metadata()?){return Err(refused());}self.validate()?;Ok(file)
    }
    /// Create a one-way channel without any initially inheritable descriptor.
    /// The private FIFO name is gone before either endpoint leaves this call.
    pub(crate) fn unlinked_fifo_pair(&self)->io::Result<(File,File)>{
        self.fifo_pair_mode(0o600)
    }
    fn fifo_pair_mode(&self,mode:libc::mode_t)->io::Result<(File,File)>{
        if !self.private||self.owner!=unsafe{libc::geteuid()}{return Err(refused());}
        self.validate()?;
        let name=c".proxy-pipe.tmp";
        if unsafe{libc::mkfifoat(self.file.as_raw_fd(),name.as_ptr(),mode)}!=0{return Err(io::Error::last_os_error());}
        let mut pending=FifoTemp{parent:&self.file,name,owner:self.owner,inode:None,removed:false};
        let (expected,actual_mode)=fifo_identity(&self.file,name,self.owner)?;pending.inode=Some(expected);
        if actual_mode!=0o600{return Err(refused());}
        let open=|access|->io::Result<File>{
            let fd=unsafe{libc::openat(self.file.as_raw_fd(),name.as_ptr(),access|libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK)};
            if fd<0{return Err(io::Error::last_os_error());}
            Ok(unsafe{File::from_raw_fd(fd)})
        };
        // Separate open descriptions retain normal EOF/EPIPE semantics.
        let read=open(libc::O_RDONLY)?;check_fifo(&read,self.owner,expected)?;
        let write=open(libc::O_WRONLY)?;check_fifo(&write,self.owner,expected)?;
        check_fifo(&read,self.owner,expected)?;self.validate()?;
        unlink_fifo(&self.file,name,self.owner,expected)?;pending.removed=true;
        self.validate()?;
        let above_stdio=|file:File|->io::Result<File>{
            let fd=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,3)};
            if fd<0{return Err(io::Error::last_os_error());}
            Ok(unsafe{File::from_raw_fd(fd)})
        };
        Ok((above_stdio(read)?,above_stdio(write)?))
    }
    pub(crate) fn read(&self,name:&str,limit:usize,private:bool)->io::Result<Vec<u8>>{
        let mut file=self.open_regular(name,limit,private)?;
        let bytes=read_bounded(&mut file,self.owner,limit,crate::STATE_LIMIT,private)?;
        self.validate()?;Ok(bytes)
    }
    /// Replace an existing private state file relative to this retained directory.
    /// The caller must hold its existing exclusive state lock for the whole call.
    pub(crate) fn replace_existing_private(&self,name:&str,bytes:&[u8],limit:usize)->io::Result<()>{
        self.replace_with_sync(name,bytes,limit,sync_private)
    }
    pub(crate) fn replace_existing_private_leased(&self,name:&str,bytes:&[u8],limit:usize,lease:impl Fn()->io::Result<()>)->io::Result<()>{
        self.replace_with_sync_leased(name,bytes,limit,sync_private,&lease)
    }
    fn replace_with_sync(&self,name:&str,bytes:&[u8],limit:usize,mut sync:impl FnMut(&File)->io::Result<()>)->io::Result<()>{
        self.replace_with_sync_leased(name,bytes,limit,&mut sync,&||Ok(()))
    }
    /// Atomically renew a staged file under the caller's exclusive lock. Bind
    /// the destination to the metadata captured when its contents were verified.
    pub(crate) fn renew_retained_private(
        &self, name: &str, expected: &Metadata, bytes: &[u8], limit: usize,
        mut lease: impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        self.replace_retained(name, Some(expected), ".policy-renewal.tmp", bytes, limit, sync_private, &mut lease)
    }
    fn replace_with_sync_leased(&self,name:&str,bytes:&[u8],limit:usize,sync:impl FnMut(&File)->io::Result<()>,lease:&impl Fn()->io::Result<()>)->io::Result<()>{
        self.replace_retained(name, None, STATE_TEMP, bytes, limit, sync, &mut || lease())
    }
    fn replace_retained(&self, name: &str, expected: Option<&Metadata>, temp_name: &str,
        bytes: &[u8], limit: usize, mut sync: impl FnMut(&File) -> io::Result<()>,
        lease: &mut impl FnMut() -> io::Result<()>,
    ) -> io::Result<()> {
        lease()?;
        if !self.private||self.owner!=unsafe{libc::geteuid()}||bytes.len()>limit||name==temp_name{return Err(refused());}
        let old=self.open_regular(name,limit,true)?;let before=old.metadata()?;
        if expected.is_some_and(|verified| identity(verified) != identity(&before)) { return Err(refused()); }
        let target=CString::new(name).map_err(|_|refused())?;
        // One reserved name bounds crash leftovers across restarts. The caller's
        // exclusive Store lock prevents another live commit from owning it.
        let temporary=CString::new(temp_name).map_err(|_|refused())?;
        match self.open_regular(temp_name,limit,true){
            Ok(stale)=>{lease()?;unlink_owned(&self.file,&temporary,&stale)?;},
            Err(error) if error.kind()==io::ErrorKind::NotFound=>{},
            Err(error)=>return Err(error),
        }
        self.validate()?;
        lease()?;
        let raw=unsafe{libc::openat(self.file.as_raw_fd(),temporary.as_ptr(),
            libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_CLOEXEC|libc::O_NONBLOCK,0o600)};
        if raw<0{return Err(io::Error::last_os_error());}
        let mut pending=PrivateTemp{parent:&self.file,name:temporary,file:unsafe{File::from_raw_fd(raw)},renamed:false};
        bounded_metadata(&pending.file.metadata()?,self.owner,limit,crate::STATE_LIMIT,true)?;
        acl_deny_only(pending.file.as_raw_fd())?;
        lease()?;pending.file.write_all(bytes)?;sync(&pending.file)?;
        let after=pending.file.metadata()?;bounded_metadata(&after,self.owner,limit,crate::STATE_LIMIT,true)?;
        if after.len()!=bytes.len() as u64{return Err(refused());}
        acl_deny_only(pending.file.as_raw_fd())?;self.validate()?;
        let current=self.open_regular(name,limit,true)?;
        if identity(&before)!=identity(&current.metadata()?){return Err(refused());}
        lease()?;
        if unsafe{libc::renameat(self.file.as_raw_fd(),pending.name.as_ptr(),self.file.as_raw_fd(),target.as_ptr())}<0{return Err(io::Error::last_os_error());}
        pending.renamed=true;
        self.file.sync_all()?;sync(&pending.file)?;self.validate()?;lease()
    }
    /// Publish once, relative to a retained private service directory. Never
    /// overwrite a competing identity, even between validation and rename.
    #[cfg(all(target_os = "macos", feature = "portable-proxy"))]
    pub(crate) fn create_private_once(&self, name: &str, bytes: &[u8], limit: usize) -> io::Result<()> {
        if !self.private || self.owner != unsafe { libc::geteuid() } || bytes.is_empty()
            || bytes.len() > limit || limit > crate::STATE_LIMIT { return Err(refused()); }
        let target = Self::leaf_name(name)?;
        let staging = format!(".{name}.pending");
        let temp = Self::leaf_name(&staging)?;
        self.require_absent(name)?;
        // A crash before publication may leave one partial file. A live
        // writer owns the advisory lock from open through publication.
        match self.open_regular(&staging, limit, true) {
            Ok(stale) => {
                fs2::FileExt::try_lock_exclusive(&stale)?;
                unlink_owned(&self.file, &temp, &stale)?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        let parent = self.file.as_raw_fd();
        let flags = libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW
            | libc::O_CLOEXEC | libc::O_NONBLOCK | libc::O_EXLOCK;
        let fd = unsafe { libc::openat(parent, temp.as_ptr(), flags, 0o600) };
        if fd < 0 { return Err(io::Error::last_os_error()); }
        let mut pending = PrivateTemp {
            parent: &self.file, name: temp, file: unsafe { File::from_raw_fd(fd) }, renamed: false,
        };
        bounded_metadata(&acl_metadata(&pending.file)?, self.owner, limit, crate::STATE_LIMIT, true)?;
        pending.file.write_all(bytes)?;
        pending.file.sync_all()?;
        let written = acl_metadata(&pending.file)?;
        let current = self.open_regular(&staging, limit, true)?;
        if written.len() != bytes.len() as u64 || identity(&written) != identity(&current.metadata()?) {
            return Err(refused());
        }
        self.validate()?;
        if unsafe { libc::renameatx_np(parent, pending.name.as_ptr(), parent, target.as_ptr(), libc::RENAME_EXCL) } != 0 {
            return Err(io::Error::last_os_error());
        }
        pending.renamed = true;
        self.file.sync_all()?;
        self.validate()
    }
    /// Re-establish the flush boundary even after a prior ambiguous IO failure.
    pub(crate) fn sync_existing_private(&self,name:&str,limit:usize)->io::Result<()>{
        let file=self.open_regular_update(name,limit,true)?;
        sync_private(&file)?;self.file.sync_all()?;sync_private(&file)?;self.validate()
    }
    /// An installer-created empty lock, even in a non-writable public run directory.
    /// Unlike state replacement, this never creates or writes file contents.
    pub(crate) fn socket_lock(&self,name:&str)->io::Result<File>{
        if self.owner!=unsafe{libc::geteuid()}{return Err(refused());}
        let file=self.regular_mode(name,64,true,true)?;
        if file.metadata()?.len()!=0{return Err(refused());}Ok(file)
    }
    pub(crate) fn same_directory(&self,other:&Self)->io::Result<bool>{
        self.validate()?;other.validate()?;
        let a=self.file.metadata()?;let b=other.file.metadata()?;
        Ok(a.dev()==b.dev()&&a.ino()==b.ino()&&self.owner==other.owner)
    }
    fn socket_name(name:&str)->io::Result<CString>{
        if name.is_empty()||name.len()>64||!name.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b"-._".contains(&b))
            ||matches!(name,"."|".."){return Err(refused());}
        CString::new(name).map_err(|_|refused())
    }
    pub(crate) fn socket_identity(&self,name:&str)->io::Result<SocketIdentity>{
        self.validate()?;let name=Self::socket_name(name)?;
        let mut value=std::mem::MaybeUninit::<libc::stat>::uninit();
        if unsafe{libc::fstatat(self.file.as_raw_fd(),name.as_ptr(),value.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(io::Error::last_os_error());}
        let value=unsafe{value.assume_init()};
        if value.st_mode as u32&libc::S_IFMT as u32!=libc::S_IFSOCK as u32||value.st_uid!=self.owner||value.st_nlink!=1{return Err(refused());}
        self.validate()?;Ok(SocketIdentity{device:value.st_dev as u64,inode:value.st_ino as u64})
    }
    pub(crate) fn socket_mode(&self,name:&str,expected:SocketIdentity)->io::Result<()>{
        if self.socket_identity(name)?!=expected{return Err(refused());}
        let c=Self::socket_name(name)?;
        if unsafe{libc::fchmodat(self.file.as_raw_fd(),c.as_ptr(),0o666,libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(io::Error::last_os_error());}
        if self.socket_identity(name)?!=expected{return Err(refused());}Ok(())
    }
    /// Delete only the retained directory's exact owned socket, never a collision.
    /// Mode is deliberately not required: cleanup must work after failed chmod.
    pub(crate) fn remove_socket(&self,name:&str,expected:SocketIdentity)->io::Result<()>{
        if self.socket_identity(name)?!=expected{return Err(refused());}
        let name=Self::socket_name(name)?;
        if unsafe{libc::unlinkat(self.file.as_raw_fd(),name.as_ptr(),0)}!=0{return Err(io::Error::last_os_error());}
        self.validate()
    }
    #[cfg(test)]
    pub(crate) fn fixture(path:&Path)->io::Result<Self>{
        // Explicit fixture entry; production open always walks from root.
        Self::from_file(File::open(path)?,unsafe{libc::geteuid()},true)
    }
    #[cfg(test)]
    pub(crate) fn fixture_public(path:&Path)->io::Result<Self>{
        Self::from_file(File::open(path)?,unsafe{libc::geteuid()},false)
    }
}

fn fifo_identity(parent:&File,name:&CStr,owner:u32)->io::Result<((u64,u64),u32)>{
    let mut value=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.as_raw_fd(),name.as_ptr(),value.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(io::Error::last_os_error());}
    let value=unsafe{value.assume_init()};
    if value.st_mode as u32&libc::S_IFMT as u32!=libc::S_IFIFO as u32||value.st_uid!=owner||value.st_nlink!=1{return Err(refused());}
    Ok(((value.st_dev as u64,value.st_ino as u64),value.st_mode as u32&0o7777))
}
fn check_fifo(file:&File,owner:u32,expected:(u64,u64))->io::Result<()>{
    let before=file.metadata()?;
    if !before.file_type().is_fifo()||before.uid()!=owner||before.nlink()!=1||before.mode()&0o7777!=0o600
        ||(before.dev(),before.ino())!=expected{return Err(refused());}
    acl_deny_only(file.as_raw_fd())?;
    if identity(&before)!=identity(&file.metadata()?){return Err(refused());}Ok(())
}
fn unlink_fifo(parent:&File,name:&CStr,owner:u32,expected:(u64,u64))->io::Result<()>{
    // Mode may have been reduced by umask. It does not change which FIFO we own.
    if fifo_identity(parent,name,owner)?.0!=expected{return Err(refused());}
    if unsafe{libc::unlinkat(parent.as_raw_fd(),name.as_ptr(),0)}!=0{return Err(io::Error::last_os_error());}Ok(())
}
struct FifoTemp<'a>{parent:&'a File,name:&'static CStr,owner:u32,inode:Option<(u64,u64)>,removed:bool}
impl Drop for FifoTemp<'_>{
    fn drop(&mut self){if !self.removed{if let Some(inode)=self.inode{let _=unlink_fifo(self.parent,self.name,self.owner,inode);}}}
}

// Rust1.94.1 sync_all already uses F_FULLFSYNC on Apple, fsync elsewhere.
// Unsupported media errors stay visible; native persistence remains best effort.
fn sync_private(file:&File)->io::Result<()>{file.sync_all()}
struct PrivateTemp<'a>{parent:&'a File,name:CString,file:File,renamed:bool}
fn unlink_owned(parent:&File,name:&CString,file:&File)->io::Result<()>{
    let owned=file.metadata()?;
    let mut current=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.as_raw_fd(),name.as_ptr(),current.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(io::Error::last_os_error());}
    let current=unsafe{current.assume_init()};
    if current.st_dev as u64!=owned.dev()||current.st_ino as u64!=owned.ino()||current.st_nlink!=1
        ||(current.st_mode as u32&libc::S_IFMT as u32)!=libc::S_IFREG as u32{return Err(refused());}
    if unsafe{libc::unlinkat(parent.as_raw_fd(),name.as_ptr(),0)}!=0{return Err(io::Error::last_os_error());}
    Ok(())
}
impl Drop for PrivateTemp<'_>{
    fn drop(&mut self){if !self.renamed{let _=unlink_owned(self.parent,&self.name,&self.file);}}
}

#[cfg(not(target_os="macos"))]
pub(crate) fn acl_deny_only(_descriptor: i32) -> io::Result<()> { Ok(()) }

#[cfg(target_os="macos")]
pub(crate) fn acl_deny_only(descriptor: i32) -> io::Result<()> {
    unsafe extern "C" { fn acl_get_fd_np(fd:i32,kind:u32)->*mut libc::c_void; }
    acl_value_deny_only(unsafe{acl_get_fd_np(descriptor,0x100)})
}

#[cfg(target_os="macos")]
fn acl_value_deny_only(value:*mut libc::c_void) -> io::Result<()> {
    unsafe extern "C" {
        fn acl_valid(acl:*mut libc::c_void)->i32;
        fn acl_get_entry(acl:*mut libc::c_void,id:i32,entry:*mut *mut libc::c_void)->i32;
        fn acl_get_tag_type(entry:*mut libc::c_void,tag:*mut u32)->i32;
        fn acl_free(value:*mut libc::c_void)->i32;
    }
    if value.is_null() {
        return if io::Error::last_os_error().raw_os_error()==Some(libc::ENOENT) { Ok(()) } else { Err(refused()) };
    }
    struct Acl(*mut libc::c_void);
    impl Drop for Acl { fn drop(&mut self) { unsafe{acl_free(self.0);} } }
    let acl=Acl(value);
    if unsafe{acl_valid(acl.0)}!=0 { return Err(refused()); }
    for index in 0..=169 {
        let mut entry=std::ptr::null_mut();
        if unsafe{acl_get_entry(acl.0,if index==0{0}else{-1},&mut entry)}!=0 {
            return if io::Error::last_os_error().raw_os_error()==Some(libc::EINVAL) { Ok(()) } else { Err(refused()) };
        }
        let mut tag=0;
        if index==169 || entry.is_null() || unsafe{acl_get_tag_type(entry,&mut tag)}!=0 || tag!=2 { return Err(refused()); }
    }
    Err(refused())
}

/// Verify a socket leaf without opening/connecting it. Its already verified
/// directory must remain protected by the installation. Darwin extended grants
/// are refused in addition to the exact POSIX mode and owner checks.
#[cfg(any(target_os="macos",test))]
pub(crate) fn verify_socket(path:&Path,owner:u32,mode:u32)->io::Result<()> {
    use std::os::unix::fs::FileTypeExt;
    if !path.is_absolute()||owner==u32::MAX||!matches!(mode,0o600|0o660|0o666){return Err(refused());}
    let before=std::fs::symlink_metadata(path)?;
    if !before.file_type().is_socket()||before.uid()!=owner||before.nlink()!=1||before.mode()&0o7777!=mode{return Err(refused());}
    #[cfg(target_os="macos")]{
        unsafe extern "C" {fn acl_get_link_np(path:*const libc::c_char,kind:u32)->*mut libc::c_void;}
        let name=CString::new(path.as_os_str().as_bytes()).map_err(|_|refused())?;
        acl_value_deny_only(unsafe{acl_get_link_np(name.as_ptr(),0x100)})?;
    }
    if identity(&before)!=identity(&std::fs::symlink_metadata(path)?){return Err(refused());}
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{ffi::OsStr, fs, os::unix::fs::{PermissionsExt,symlink}};

    fn fixture() -> tempfile::TempDir {
        let directory=tempfile::tempdir().unwrap();
        fs::set_permissions(directory.path(),fs::Permissions::from_mode(0o700)).unwrap();directory
    }
    fn check(root:&Path,names:&[&str],leaf:Leaf)->io::Result<File>{
        let names:Vec<_>=names.iter().map(OsStr::new).collect();
        // Only tests delegate a fixture root to the current sandbox account.
        // Production verify always starts at / with ancestor owner 0.
        walk(File::open(root)?,&names,leaf,unsafe{libc::geteuid()})
    }
    fn directory(private:bool)->Leaf{Leaf::Directory{owner:unsafe{libc::geteuid()},private}}

    #[test]
    fn unix_protection_fifo_pairs_are_unlinked_noninheritable_and_preserve_eof(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        let (mut read,mut write)=directory.unlinked_fifo_pair().unwrap();
        assert_eq!(fs::read_dir(root.path()).unwrap().count(),0);
        for file in [&read,&write]{
            assert!(file.as_raw_fd()>=3);assert_eq!(file.metadata().unwrap().nlink(),0);
            assert_ne!(unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFD)}&libc::FD_CLOEXEC,0);
            assert_ne!(unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFL)}&libc::O_NONBLOCK,0);
        }
        assert_eq!(unsafe{libc::fcntl(read.as_raw_fd(),libc::F_GETFL)}&libc::O_ACCMODE,libc::O_RDONLY);
        assert_eq!(unsafe{libc::fcntl(write.as_raw_fd(),libc::F_GETFL)}&libc::O_ACCMODE,libc::O_WRONLY);
        let mut byte=[0;1];assert_eq!(read.read(&mut byte).unwrap_err().kind(),io::ErrorKind::WouldBlock);
        write.write_all(b"synthetic").unwrap();let mut bytes=[0;9];read.read_exact(&mut bytes).unwrap();assert_eq!(&bytes,b"synthetic");
        drop(write);assert_eq!(read.read(&mut byte).unwrap(),0);
    }
    #[test]
    fn unix_protection_fifo_wrong_creation_mode_is_refused_and_owned_entry_removed(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        // Exercise an owner-bit restriction without changing process-wide umask.
        for mode in [0,0o200,0o400]{
            assert!(directory.fifo_pair_mode(mode).is_err());
            assert_eq!(fs::read_dir(root.path()).unwrap().count(),0);
        }
        assert!(directory.unlinked_fifo_pair().is_ok());
    }
    #[test]
    fn unix_protection_fifo_collision_never_removes_an_existing_entry(){
        for kind in 0..4{
            let root=fixture();let victim=root.path().join("victim");fs::write(&victim,b"unchanged").unwrap();
            let path=root.path().join(".proxy-pipe.tmp");
            match kind{
                0=>fs::write(&path,b"existing").unwrap(),
                1=>std::os::unix::fs::symlink(&victim,&path).unwrap(),
                2=>fs::hard_link(&victim,&path).unwrap(),
                _=>{let path=CString::new(path.as_os_str().as_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(path.as_ptr(),0o600)},0);},
            }
            let before=fs::symlink_metadata(&path).unwrap();
            assert!(Directory::fixture(root.path()).unwrap().unlinked_fifo_pair().is_err());
            assert_eq!(identity(&before),identity(&fs::symlink_metadata(&path).unwrap()));
            assert_eq!(fs::read(&victim).unwrap(),b"unchanged");
        }
    }
    #[test]
    fn unix_protection_fifo_creation_requires_a_private_current_owner_directory(){
        let root=fixture();let file=File::open(root.path()).unwrap();
        let public=Directory::from_file(file,unsafe{libc::geteuid()},false).unwrap();assert!(public.unlinked_fifo_pair().is_err());
        let foreign=Directory{file:File::open(root.path()).unwrap(),owner:unsafe{libc::geteuid()}.wrapping_add(1),private:true};
        assert!(foreign.unlinked_fifo_pair().is_err());assert_eq!(fs::read_dir(root.path()).unwrap().count(),0);
    }
    #[test]
    fn unix_protection_fifo_creation_retains_the_original_directory_after_rename(){
        let root=fixture();let path=root.path().join("original");fs::create_dir(&path).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();let directory=Directory::fixture(&path).unwrap();
        let retained=root.path().join("retained");fs::rename(&path,&retained).unwrap();fs::create_dir(&path).unwrap();
        fs::write(path.join(".proxy-pipe.tmp"),b"replacement").unwrap();
        let (mut read,mut write)=directory.unlinked_fifo_pair().unwrap();write.write_all(b"kept").unwrap();let mut bytes=[0;4];read.read_exact(&mut bytes).unwrap();assert_eq!(&bytes,b"kept");
        assert_eq!(fs::read_dir(retained).unwrap().count(),0);assert_eq!(fs::read(path.join(".proxy-pipe.tmp")).unwrap(),b"replacement");
    }

    #[test]
    fn unix_protection_walk_rejects_symlinks_and_non_directories(){
        let root=fixture();fs::create_dir(root.path().join("real")).unwrap();
        fs::write(root.path().join("plain"),b"synthetic").unwrap();
        symlink("real",root.path().join("alias")).unwrap();
        assert!(check(root.path(),&["real"],directory(false)).is_ok());
        assert!(check(root.path(),&["alias"],directory(false)).is_err());
        assert!(check(root.path(),&["plain"],directory(false)).is_err());
        fs::create_dir(root.path().join("real/child")).unwrap();
        assert!(check(root.path(),&["alias","child"],directory(false)).is_err());
    }

    #[test]
    fn unix_protection_checks_owners_private_modes_and_every_ancestor(){
        let root=fixture();let child=root.path().join("child");fs::create_dir(&child).unwrap();
        fs::set_permissions(&child,fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check(root.path(),&["child"],directory(false)).is_ok());
        assert!(check(root.path(),&["child"],directory(true)).is_err());
        assert!(check(root.path(),&["child"],Leaf::Directory{owner:u32::MAX,private:false}).is_err());
        fs::set_permissions(&child,fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check(root.path(),&["child"],directory(true)).is_ok());
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check(root.path(),&["child"],directory(true)).is_err());
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&child,fs::Permissions::from_mode(0o720)).unwrap();
        assert!(check(root.path(),&["child"],directory(false)).is_err());
    }

    #[test]
    fn unix_protection_executable_refuses_hardlinks_setid_and_missing_execute(){
        let root=fixture();let executable=root.path().join("program");fs::write(&executable,b"synthetic, never executed").unwrap();
        fs::set_permissions(&executable,fs::Permissions::from_mode(0o700)).unwrap();
        assert!(check(root.path(),&["program"],Leaf::Executable).is_ok());
        fs::hard_link(&executable,root.path().join("copy")).unwrap();
        assert!(check(root.path(),&["program"],Leaf::Executable).is_err());fs::remove_file(root.path().join("copy")).unwrap();
        for mode in [0o600,0o4700,0o2700,0o722]{
            fs::set_permissions(&executable,fs::Permissions::from_mode(mode)).unwrap();
            assert!(check(root.path(),&["program"],Leaf::Executable).is_err());
        }
    }

    #[test]
    fn unix_protection_never_creates_or_repairs_a_missing_or_unsafe_path(){
        let root=fixture();assert!(check(root.path(),&["missing"],directory(true)).is_err());
        assert!(!root.path().join("missing").exists());
        let child=root.path().join("unsafe");fs::create_dir(&child).unwrap();
        fs::set_permissions(&child,fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check(root.path(),&["unsafe"],directory(false)).is_err());
        assert_eq!(fs::metadata(child).unwrap().mode()&0o777,0o777);
    }

    #[test]
    fn unix_protection_production_entry_rejects_relative_parent_and_untrusted_roots(){
        for path in ["", ".", "relative/path", "/", "/../Library", "/Library/../Library"]{
            assert!(verify(Path::new(path),Leaf::Directory{owner:0,private:false}).is_err());
        }
        let root=fixture();assert!(verify(root.path(),directory(true)).is_err());
    }

    #[test]
    fn unix_protection_socket_leaf_requires_exact_type_owner_and_mode(){
        let root=fixture();let path=root.path().join("ipc.sock");
        let _listener=std::os::unix::net::UnixListener::bind(&path).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o660)).unwrap();
        let owner=unsafe{libc::geteuid()};assert!(verify_socket(&path,owner,0o660).is_ok());
        assert!(verify_socket(&path,u32::MAX,0o660).is_err());
        assert!(verify_socket(&path,owner,0o666).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o666)).unwrap();
        assert!(verify_socket(&path,owner,0o666).is_ok());
        let alias=root.path().join("alias");symlink(&path,&alias).unwrap();assert!(verify_socket(&alias,owner,0o666).is_err());
        let plain=root.path().join("plain");fs::write(&plain,b"synthetic").unwrap();
        fs::set_permissions(&plain,fs::Permissions::from_mode(0o666)).unwrap();assert!(verify_socket(&plain,owner,0o666).is_err());
    }

    #[test]
    fn unix_protection_read_uses_the_verified_descriptor_after_path_replacement(){
        let root=fixture();let path=root.path().join("data");fs::write(&path,b"original").unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let owner=unsafe{libc::geteuid()};
        let file=check(root.path(),&["data"],Leaf::Regular{owner,limit:32}).unwrap();
        fs::rename(&path,root.path().join("retired")).unwrap();fs::write(&path,b"replacement").unwrap();
        assert_eq!(read_verified(file,owner,32).unwrap(),b"original");
    }

    #[test]
    fn unix_protection_read_checks_bounds_links_and_permissions_again_before_reading(){
        let root=fixture();let path=root.path().join("data");let owner=unsafe{libc::geteuid()};
        fs::write(&path,b"12345678").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        assert!(check(root.path(),&["data"],Leaf::Regular{owner,limit:7}).is_err());
        let file=check(root.path(),&["data"],Leaf::Regular{owner,limit:8}).unwrap();
        assert_eq!(read_verified(file,owner,8).unwrap(),b"12345678");
        let file=check(root.path(),&["data"],Leaf::Regular{owner,limit:8}).unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o622)).unwrap();assert!(read_verified(file,owner,8).is_err());
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        let file=check(root.path(),&["data"],Leaf::Regular{owner,limit:8}).unwrap();
        fs::hard_link(&path,root.path().join("alias")).unwrap();assert!(read_verified(file,owner,8).is_err());
        assert!(check(root.path(),&["data"],Leaf::Regular{owner,limit:0}).is_err());
    }

    #[test]
    fn unix_protection_directory_reads_keep_the_original_directory_descriptor(){
        let root=fixture();let state=root.path().join("state");fs::create_dir(&state).unwrap();
        fs::set_permissions(&state,fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(state.join("data"),b"original").unwrap();fs::set_permissions(state.join("data"),fs::Permissions::from_mode(0o600)).unwrap();
        let owner=unsafe{libc::geteuid()};let parent=Directory::fixture(root.path()).unwrap();
        let selected=parent.directory("state",owner,true).unwrap();
        fs::rename(&state,root.path().join("old")).unwrap();fs::create_dir(&state).unwrap();
        fs::set_permissions(&state,fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(state.join("data"),b"substituted").unwrap();fs::set_permissions(state.join("data"),fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(selected.read("data",32,true).unwrap(),b"original");
        assert_ne!(parent.directory("state",owner,true).unwrap().read("data",32,true).unwrap(),b"original");
        assert_ne!(unsafe{libc::fcntl(selected.file.as_raw_fd(),libc::F_GETFD)}&libc::FD_CLOEXEC,0);
    }

    #[test]
    fn unix_protection_directory_refuses_child_redirection_and_unsafe_permissions(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        fs::write(root.path().join("data"),b"private").unwrap();fs::set_permissions(root.path().join("data"),fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["", ".", "..", "../data", "/data", "sub/data", "data\0"]{assert!(directory.read(name,32,true).is_err());}
        symlink("data",root.path().join("redirect")).unwrap();assert!(directory.read("redirect",32,true).is_err());
        fs::hard_link(root.path().join("data"),root.path().join("alias")).unwrap();assert!(directory.read("data",32,true).is_err());
        fs::remove_file(root.path().join("alias")).unwrap();
        fs::set_permissions(root.path().join("data"),fs::Permissions::from_mode(0o644)).unwrap();assert!(directory.read("data",32,true).is_err());
        fs::set_permissions(root.path().join("data"),fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o755)).unwrap();assert!(directory.read("data",32,true).is_err());
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        assert!(!root.path().join("missing").exists());assert!(directory.read("missing",32,true).is_err());assert!(!root.path().join("missing").exists());
    }

    #[test]
    fn unix_protection_directory_bounds_state_without_loosening_general_reads(){
        let root=fixture();let path=root.path().join("data");fs::write(&path,b"12345678").unwrap();
        fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let directory=Directory::fixture(root.path()).unwrap();
        assert!(directory.read("data",7,true).is_err());assert_eq!(directory.read("data",8,true).unwrap(),b"12345678");
        assert!(directory.read("data",crate::STATE_LIMIT+1,true).is_err());
        assert!(check(root.path(),&["data"],Leaf::Regular{owner:unsafe{libc::geteuid()},limit:1024*1024+1}).is_err());
        let file=fs::OpenOptions::new().write(true).open(&path).unwrap();file.set_len(crate::STATE_LIMIT as u64+1).unwrap();
        assert!(directory.read("data",crate::STATE_LIMIT,true).is_err());
    }
    #[test]
    fn unix_protection_private_replace_is_relative_atomic_and_preserves_old_descriptors(){
        let root=fixture();let path=root.path().join("data");fs::write(&path,b"old").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        let directory=Directory::fixture(root.path()).unwrap();let mut old=directory.open_regular("data",32,true).unwrap();
        directory.replace_existing_private("data",b"new value",32).unwrap();assert_eq!(directory.read("data",32,true).unwrap(),b"new value");
        let mut text=String::new();old.read_to_string(&mut text).unwrap();assert_eq!(text,"old");
        assert_eq!(fs::metadata(&path).unwrap().mode()&0o777,0o600);assert_eq!(fs::read_dir(root.path()).unwrap().count(),1);
        directory.sync_existing_private("data",32).unwrap();
    }
    #[test]
    fn unix_protection_private_replace_refuses_missing_redirected_and_unbounded_targets(){
        let root=fixture();let directory=Directory::fixture(root.path()).unwrap();
        assert!(directory.replace_existing_private("missing",b"x",32).is_err());assert_eq!(fs::read_dir(root.path()).unwrap().count(),0);
        fs::write(root.path().join("data"),b"old").unwrap();fs::set_permissions(root.path().join("data"),fs::Permissions::from_mode(0o600)).unwrap();
        for name in ["../data","/data","data/child","data\0"]{assert!(directory.replace_existing_private(name,b"x",32).is_err());}
        assert!(directory.replace_existing_private("data",b"new",2).is_err());
        assert!(directory.replace_existing_private("data",b"new",crate::STATE_LIMIT+1).is_err());
        symlink("data",root.path().join("redirect")).unwrap();assert!(directory.replace_existing_private("redirect",b"x",32).is_err());
        fs::hard_link(root.path().join("data"),root.path().join("alias")).unwrap();assert!(directory.replace_existing_private("data",b"x",32).is_err());
        assert_eq!(fs::read(root.path().join("data")).unwrap(),b"old");
    }
    #[test]
    fn unix_protection_private_replace_cleanup_handles_sync_failure_and_unwind(){
        for failure in 0..3{
            let root=fixture();let path=root.path().join("data");fs::write(&path,b"old").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let directory=Directory::fixture(root.path()).unwrap();let mut calls=0;
            let result=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||directory.replace_with_sync("data",b"new",32,|_|{
                calls+=1;if failure==2{panic!("synthetic sync panic");}
                if calls==failure+1{Err(io::ErrorKind::Other.into())}else{Ok(())}
            })));
            assert!(result.is_err()||result.unwrap().is_err());
            assert_eq!(fs::read(&path).unwrap(),if failure==1{b"new"}else{b"old"});
            assert_eq!(fs::read_dir(root.path()).unwrap().count(),1);
        }
    }
    #[test]
    fn unix_protection_private_replace_keeps_the_original_directory_after_rename(){
        let root=fixture();let original=root.path().join("original");fs::create_dir(&original).unwrap();fs::set_permissions(&original,fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(original.join("data"),b"old").unwrap();fs::set_permissions(original.join("data"),fs::Permissions::from_mode(0o600)).unwrap();
        let directory=Directory::fixture(&original).unwrap();let moved=root.path().join("moved");fs::rename(&original,&moved).unwrap();fs::create_dir(&original).unwrap();fs::set_permissions(&original,fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(original.join("data"),b"replacement").unwrap();directory.replace_existing_private("data",b"new",32).unwrap();
        assert_eq!(fs::read(moved.join("data")).unwrap(),b"new");assert_eq!(fs::read(original.join("data")).unwrap(),b"replacement");
    }

    #[test]
    fn unix_protection_private_replace_recovers_one_bounded_crash_temporary(){
        let root=fixture();let path=root.path().join("data");fs::write(&path,b"old").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();
        let pending=root.path().join(STATE_TEMP);fs::write(&pending,b"uncommitted").unwrap();fs::set_permissions(&pending,fs::Permissions::from_mode(0o600)).unwrap();let directory=Directory::fixture(root.path()).unwrap();
        directory.replace_existing_private("data",b"new",32).unwrap();assert_eq!(fs::read(&path).unwrap(),b"new");assert!(!pending.exists());assert_eq!(fs::read_dir(root.path()).unwrap().count(),1);
        assert!(directory.replace_existing_private(STATE_TEMP,b"invalid target",32).is_err());
        symlink("data",&pending).unwrap();assert!(directory.replace_existing_private("data",b"blocked",32).is_err());assert_eq!(fs::read(&path).unwrap(),b"new");fs::remove_file(&pending).unwrap();
        fs::write(&pending,b"old temporary").unwrap();fs::set_permissions(&pending,fs::Permissions::from_mode(0o644)).unwrap();assert!(directory.replace_existing_private("data",b"blocked",32).is_err());
        fs::set_permissions(&pending,fs::Permissions::from_mode(0o600)).unwrap();fs::hard_link(&pending,root.path().join("alias")).unwrap();assert!(directory.replace_existing_private("data",b"blocked",32).is_err());assert_eq!(fs::read(&path).unwrap(),b"new");
    }

}
