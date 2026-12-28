//! Private complete release trees, retained by descriptors. No active install
//! path or execution authority. Only a retained Apple payload may resume its copy.
//! The lease callback is pure admission/clock checking; it must not invoke
//! observers, mutate filesystem state or acquire a new deadline.
use super::*;
use super::super::release_transition::Artifacts;
use serde::Serialize;
use sha2::{Digest,Sha256};
use std::os::unix::fs::FileExt;

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
pub(in crate::proxy::policy::installation) struct Part{pub bytes:u64,pub sha256:[u8;32]}
pub(in crate::proxy::policy::installation) const FILES:usize=7+milvago_macos_artifact_identity::APPLICATION_FILES;
pub(in crate::proxy::policy::installation) type Parts=[Part;FILES];
#[derive(Clone)]
struct Entry{parent:Option<usize>,name:String,part:Option<usize>,maximum:u64}
// Both release roots must name the same operation.
fn layout_operation(expected:&Artifacts)->Result<uuid::Uuid>{
    let mut operation=None;
    for(location,namespace)in [(&expected.source,"release-source"),(&expected.staging,"release-staging")]{
        let path=expected.binaries[0].release_path(location).map_err(|_|refused())?;
        let root=path.parent().ok_or_else(refused)?;let name=root.file_name().and_then(|n|n.to_str()).ok_or_else(refused)?;
        let parsed=uuid::Uuid::parse_str(name)?;
        if parsed.is_nil()||parsed==uuid::Uuid::max()||parsed.to_string()!=name||root.parent().and_then(|p|p.file_name()).and_then(|n|n.to_str())!=Some(namespace)
            ||operation.is_some_and(|old|old!=parsed){return Err(refused());}operation=Some(parsed);
    }
    operation.ok_or_else(refused)
}
// The layout is closed: one entry per part, parents first, sizes within bounds.
fn check_entries(entries:&[Entry],parts:&Parts)->Result<()>{
    if entries.len()!=12+milvago_macos_artifact_identity::APPLICATION_NODES{return Err(refused());}let mut seen=[false;FILES];let mut total=0u64;let mut application=0u64;let mut resources=0u64;
    for (index,entry)in entries.iter().enumerate(){
        if entry.name.is_empty()||entry.name.contains('/')||matches!(entry.name.as_str(),"."|"..")||entry.parent.is_some_and(|p|p>=index||entries[p].part.is_some())
            ||entries[..index].iter().any(|e|e.parent==entry.parent&&e.name==entry.name){return Err(refused());}
        if let Some(i)=entry.part{
            let part=parts[i];if seen[i]||part.bytes==0||part.bytes>entry.maximum||part.sha256==[0;32]{return Err(refused());}seen[i]=true;
            total=total.checked_add(part.bytes).ok_or_else(refused)?;
            if i>=7{application+=part.bytes;if milvago_macos_artifact_identity::APPLICATION_RESOURCES.contains(&(i-7)){resources+=part.bytes;}}
        }
    }
    if seen.contains(&false)||total>5*128*1024*1024+4*1024*1024+65536||application>128*1024*1024||resources>16*1024*1024{return Err(refused());}
    Ok(())
}
pub(in crate::proxy::policy::installation) struct Layout{operation:uuid::Uuid,entries:Vec<Entry>,parts:Parts}
impl Layout{
    pub(in crate::proxy::policy::installation) fn new(expected:&Artifacts,parts:Parts)->Result<Self>{
        let operation=layout_operation(expected)?;
        let mut entries=Vec::with_capacity(12+milvago_macos_artifact_identity::APPLICATION_NODES);
        for (i,binary) in expected.binaries.iter().enumerate(){
            if parts[i]!=(Part{bytes:binary.bytes(),sha256:*binary.sha256()}){return Err(refused());}
            entries.push(Entry{parent:None,name:binary.name().into(),part:Some(i),maximum:128*1024*1024});
        }
        entries.push(Entry{parent:None,name:"Milvago Review.app".into(),part:None,maximum:0});
        for (parent,name,part,maximum) in [(Some(2),"Contents",None,0),(Some(3),"MacOS",None,0),(Some(3),"_CodeSignature",None,0),
            (Some(3),"Info.plist",Some(2),65536),(Some(4),"milvago-macos-review",Some(3),128*1024*1024),
            (Some(4),"milvago-code-verifier",Some(4),128*1024*1024),(Some(5),"CodeResources",Some(5),2*1024*1024),(Some(3),"CodeResources",Some(6),2*1024*1024)]{
            entries.push(Entry{parent,name:name.into(),part,maximum});
        }
        for(i,(bytes,sha256))in expected.review.executable_sizes().into_iter().zip(expected.review.executable_sha256()).enumerate(){
            if parts[3+i]!=(Part{bytes,sha256}){return Err(refused());}
        }
        let app=expected.application.release_path(&expected.source).map_err(|_|refused())?;
        let name=app.file_name().and_then(|v|v.to_str()).ok_or_else(refused)?;
        let app_index=entries.len();entries.push(Entry{parent:None,name:name.into(),part:None,maximum:0});
        let nodes=expected.application.nodes().map_err(|_|refused())?;
        for node in nodes{
            entries.push(Entry{parent:Some(node.parent().map_or(app_index,|p|app_index+1+p)),name:node.name().into(),
                part:node.file().map(|f|7+f.index()),maximum:node.file().map(|f|f.maximum_bytes()).transpose().map_err(|_|refused())?.unwrap_or(0)});
        }
        for(i,(bytes,sha256))in expected.application.executable_sizes().into_iter().zip(expected.application.executable_sha256()).enumerate(){
            if parts[7+milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[i]]!=(Part{bytes,sha256}){return Err(refused());}
        }
        check_entries(&entries,&parts)?;
        Ok(Self{operation,entries,parts})
    }
    #[cfg(test)]pub(in crate::proxy::policy::installation) fn fixture_entries(&self)->Vec<(Option<usize>,String,Option<usize>)>{self.entries.iter().map(|e|(e.parent,e.name.clone(),e.part)).collect()}
}
pub(in crate::proxy::policy::installation) fn open(parent:&File,name:&str,directory:bool)->Result<File>{
    let name=std::ffi::CString::new(name)?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC|if directory{libc::O_DIRECTORY}else{0})};
    if fd<0{return Err(std::io::Error::last_os_error().into());}Ok(unsafe{File::from_raw_fd(fd)})
}
pub(in crate::proxy::policy::installation) fn object(file:&File,directory:bool)->Result<Metadata>{
    let m=protected_unix::acl_metadata(file)?;
    if m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=if directory{0o700}else{0o600}
        ||if directory{!m.is_dir()}else{!m.is_file()||m.nlink()!=1}{return Err(refused());}Ok(m)
}
fn same_directory(a:&Metadata,b:&Metadata)->bool{a.dev()==b.dev()&&a.ino()==b.ino()&&a.uid()==b.uid()&&a.gid()==b.gid()&&a.mode()==b.mode()}
pub(in crate::proxy::policy::installation) fn named(parent:&File,name:&str,file:&File,directory:bool)->Result<()>{
    let other=open(parent,name,directory)?;let a=object(file,directory)?;let b=object(&other,directory)?;
    let result=if if directory{same_directory(&a,&b)}else{identity(&a)==identity(&b)}{Ok(())}else{Err(refused())};result.and(close(other))
}
pub(in crate::proxy::policy::installation) fn mkdir(parent:&File,name:&str,lease:&impl Fn()->Result<()>)->Result<File>{
    let name_c=std::ffi::CString::new(name)?;lease()?;
    if unsafe{libc::mkdirat(parent.as_raw_fd(),name_c.as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}
    let file=open(parent,name,true)?;directories::fresh_group_leased(&file,lease)?;object(&file,true)?;named(parent,name,&file,true)?;lease()?;sync(&file)?;lease()?;sync(parent)?;lease()?;Ok(file)
}
fn existing(parent: &File, name: &str, directory: bool) -> Result<Option<File>> {
    match open(parent, name, directory) {
        Ok(file) => Ok(Some(file)),
        Err(e)
            if e.downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
        {
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

// The writer creates nodes in layout order. Only that prefix, including at
// most one short final file, can be the result of an interrupted transfer.
fn retained_prefix(
    root: &File,
    layout: &Layout,
    lease: &impl Fn() -> Result<()>,
) -> Result<Vec<File>> {
    let device = object(root, true)?.dev();
    let mut files = Vec::with_capacity(layout.entries.len());
    for entry in &layout.entries {
        lease()?;
        let parent = entry.parent.map_or(root, |i| &files[i]);
        let Some(file) = existing(parent, &entry.name, entry.part.is_none())? else {
            break;
        };
        let meta = object(&file, entry.part.is_none())?;
        if meta.dev() != device {
            return Err(refused());
        }
        named(parent, &entry.name, &file, entry.part.is_none())?;
        files.push(file);
        if let Some(part) = entry.part {
            let size = layout.parts[part].bytes;
            if meta.len() > size {
                return Err(refused());
            }
            if meta.len() < size {
                break;
            }
        }
    }
    let prefix = &layout.entries[..files.len()];
    for parent in std::iter::once(None).chain(
        prefix
            .iter()
            .enumerate()
            .filter_map(|(i, e)| e.part.is_none().then_some(Some(i))),
    ) {
        lease()?;
        let names = prefix
            .iter()
            .filter(|e| e.parent == parent)
            .map(|e| e.name.as_str())
            .collect::<Vec<_>>();
        service_layout::inventory(parent.map_or(root, |i| &files[i]), &names)?;
    }
    Ok(files)
}

fn receive_file<R: super::super::release_packet::Reader>(
    parent: &File,
    name: &str,
    index: usize,
    part: Part,
    prior: Option<File>,
    packet: &mut super::super::release_packet::Packet<R>,
    lease: &impl Fn() -> Result<()>,
) -> Result<File> {
    let cname = std::ffi::CString::new(name)?;
    let mut offset = 0;
    let mut buffer = [0u8; 65536];
    let file = if let Some(held) = prior {
        let before = object(&held, false)?;
        if before.len() > part.bytes {
            return Err(refused());
        }
        let mut saved = [0u8; 65536];
        while offset < before.len() {
            let limit = (before.len() - offset).min(buffer.len() as u64) as usize;
            let count = packet.read_part(index, offset, &mut buffer[..limit], lease)?;
            if count == 0 {
                return Err(refused());
            }
            held.read_exact_at(&mut saved[..count], offset)?;
            if buffer[..count] != saved[..count] {
                return Err(refused());
            }
            offset += count as u64;
        }
        if identity(&before) != identity(&object(&held, false)?) {
            return Err(refused());
        }
        named(parent, name, &held, false)?;
        if offset == part.bytes {
            if packet.read_part(index, offset, &mut [0], lease)? != 0 {
                return Err(refused());
            }
            hash(&held, part, lease)?;
            return Ok(held);
        }
        lease()?;
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDWR
                    | libc::O_APPEND
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let opened = unsafe { File::from_raw_fd(fd) };
        if identity(&object(&opened, false)?) != identity(&before) {
            return Err(refused());
        }
        close(held)?;
        opened
    } else {
        lease()?;
        let fd = unsafe {
            libc::openat(
                parent.as_raw_fd(),
                cname.as_ptr(),
                libc::O_RDWR
                    | libc::O_CREAT
                    | libc::O_EXCL
                    | libc::O_NOFOLLOW
                    | libc::O_NONBLOCK
                    | libc::O_CLOEXEC,
                0o600,
            )
        };
        if fd < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let created = unsafe { File::from_raw_fd(fd) };
        directories::fresh_group_leased(&created, lease)?;
        created
    };
    let mut file = file;
    let before = object(&file, false)?;
    if before.len() != offset {
        return Err(refused());
    }
    while offset < part.bytes {
        let got = packet.read_part(index, offset, &mut buffer, lease)?;
        if got == 0 {
            return Err(refused());
        }
        lease()?;
        file.write_all(&buffer[..got])?;
        offset += got as u64;
    }
    if packet.read_part(index, offset, &mut [0], lease)? != 0 {
        return Err(refused());
    }
    hash(&file, part, lease)?;
    lease()?;
    sync(&file)?;
    lease()?;
    sync(parent)?;
    named(parent, name, &file, false)?;
    let after = object(&file, false)?;
    if before.dev() != after.dev() || before.ino() != after.ino() {
        return Err(refused());
    }
    let readonly = open(parent, name, false)?;
    if identity(&object(&readonly, false)?) != identity(&after) {
        return Err(refused());
    }
    close(file)?;
    Ok(readonly)
}

/// The imported receipt chooses one representation for the entire transaction.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u32)]
pub(in crate::proxy::policy::installation) enum WitnessFormat {
    Legacy = 1,
    Volume = 2,
}
impl WitnessFormat {
    pub(in crate::proxy::policy::installation) fn from_schema(schema: u32) -> Result<Self> {
        match schema {
            1 => Ok(Self::Legacy),
            2 => Ok(Self::Volume),
            _ => Err(refused()),
        }
    }

    pub(in crate::proxy::policy::installation) fn for_writer(enrolled_version: &str) -> Self {
        // A package helping a different, enrolled agent must produce receipts
        // that agent can validate. New ordinary updates use the volume format.
        if enrolled_version == env!("CARGO_PKG_VERSION") { Self::Volume } else { Self::Legacy }
    }
}

#[derive(Serialize)]
struct VolumeNode {
    inode: u64,
    mode: u32,
    uid: u32,
    gid: u32,
    links: u64,
    bytes: u64,
    modified: (i64, i64),
    changed: (i64, i64),
}

impl VolumeNode {
    fn capture(metadata: &Metadata, device: u64) -> Result<Self> {
        if metadata.dev() != device { return Err(refused()); }
        Ok(Self {
            inode: metadata.ino(), mode: metadata.mode(), uid: metadata.uid(), gid: metadata.gid(),
            links: metadata.nlink(), bytes: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
            changed: (metadata.ctime(), metadata.ctime_nsec()),
        })
    }
}

enum Installation<'a>{Borrowed(&'a RootDirectory),Owned(RootDirectory)}
impl std::ops::Deref for Installation<'_>{type Target=RootDirectory;fn deref(&self)->&RootDirectory{match self{Self::Borrowed(root)=>root,Self::Owned(root)=>root}}}
impl Installation<'_>{fn close(self)->Result<()>{match self{Self::Borrowed(_)=>Ok(()),Self::Owned(root)=>root.close()}}}
struct Namespace<'a>{installation:Installation<'a>,name:&'static str,file:File,metadata:Metadata}
impl<'a> Namespace<'a>{
    fn volume_scope(&self) -> Result<Vec<u8>> {
        self.check()?;
        let node = crate::macos_file_identity::PersistentIdentity::of_file(&self.file)?;
        if node.inode != self.metadata.ino() { return Err(refused()); }
        Ok(serde_json::to_vec(&(node, self.metadata.uid(), self.metadata.gid(), self.metadata.mode()))?)
    }

    fn open(installation:&'a RootDirectory,name:&'static str,create:bool,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::open_scope(Installation::Borrowed(installation),name,create,lease)
    }
    fn open_scope(installation:Installation<'a>,name:&'static str,create:bool,lease:&impl Fn()->Result<()>)->Result<Self>{
        lease()?;installation.check()?;if !installation.private||!matches!(name,"release-source"|"release-staging"|"release-executable"){return Err(refused());}
        let file=match open(&installation.file,name,true){Ok(f)=>f,Err(e)=>{
            // Only a missing fixed release namespace can be created. Existing
            // unexpected objects are preserved, never removed or repaired.
            if !create||installation.has_entry(name)?{return Err(e);}mkdir(&installation.file,name,lease)?
        }};
        let metadata=object(&file,true)?;if metadata.dev()!=installation.file.metadata()?.dev(){return Err(refused());}let value=Self{installation,name,file,metadata};value.check()?;lease()?;Ok(value)
    }
    fn check(&self)->Result<()>{self.installation.check()?;if !same_directory(&self.metadata,&object(&self.file,true)?){return Err(refused());}named(&self.installation.file,self.name,&self.file,true)}
    fn borrowed_installation(&self)->Result<&'a RootDirectory>{match &self.installation{Installation::Borrowed(root)=>Ok(*root),Installation::Owned(_)=>Err(refused())}}
    fn close(self)->Result<()>{let file=close(self.file);let installation=self.installation.close();file.and(installation)}
}
pub(in crate::proxy::policy::installation) fn hash(file:&File,part:Part,lease:&impl Fn()->Result<()>)->Result<()>{
    hash_checked(file,part,lease,|file|object(file,false))
}
fn hash_checked(file:&File,part:Part,lease:&impl Fn()->Result<()>,metadata:impl Fn(&File)->Result<Metadata>)->Result<()>{
    lease()?;let before=metadata(file)?;if before.len()!=part.bytes{return Err(refused());}
    let mut hash=Sha256::new();let mut buf=[0;65536];let mut offset=0;
    while offset<part.bytes{lease()?;let size=(part.bytes-offset).min(buf.len()as u64)as usize;let n=file.read_at(&mut buf[..size],offset)?;if n==0{return Err(refused());}hash.update(&buf[..n]);offset+=n as u64;}
    let mut extra=[0];let digest:[u8;32]=hash.finalize().into();
    if file.read_at(&mut extra,offset)?!=0||digest!=part.sha256||identity(&before)!=identity(&metadata(file)?){return Err(refused());}lease()
}

#[path="install_macos_release_executable_files.rs"]
mod executable;
pub(in crate::proxy::policy::installation) use executable::Executable;
/// Copy one already-retained private source into an exclusive private file.
/// `lease` and `check` perform only local checks, never external observations.
pub(in crate::proxy::policy::installation) fn copy_file(parent:&File,name:&str,part:Part,input:&File,lease:&impl Fn()->Result<()>,check:&impl Fn()->Result<()>)->Result<File>{
    let name_c=std::ffi::CString::new(name)?;lease()?;check()?;lease()?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),name_c.as_ptr(),libc::O_RDWR|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}let mut file=unsafe{File::from_raw_fd(fd)};directories::fresh_group_leased(&file,lease)?;
    let before=object(&file,false)?;if before.len()!=0{return Err(refused());}
    let mut offset=0;let mut buffer=[0;65536];while offset<part.bytes{
        lease()?;check()?;let size=(part.bytes-offset).min(buffer.len()as u64)as usize;let got=input.read_at(&mut buffer[..size],offset)?;
        if got==0{return Err(refused());}
        #[cfg(test)]after_read();
        lease()?;file.write_all(&buffer[..got])?;offset+=got as u64;
    }
    hash(&file,part,lease)?;lease()?;sync(&file)?;lease()?;sync(parent)?;named(parent,name,&file,false)?;
    let after=object(&file,false)?;if before.dev()!=after.dev()||before.ino()!=after.ino(){return Err(refused());}
    let readonly=open(parent,name,false)?;if identity(&object(&readonly,false)?)!=identity(&after){return Err(refused());}close(file)?;Ok(readonly)
}
pub(in crate::proxy::policy::installation) struct Tree<'a>{namespace:Namespace<'a>,operation:String,root:File,metadata:Metadata,files:Vec<File>,identities:Vec<Metadata>,layout:Layout}
pub(in crate::proxy::policy::installation) struct BinaryInput<'a,'b>{tree:&'a Tree<'b>,expected:[milvago_macos_artifact_identity::ExpectedInstalledBinary;2]}
impl super::super::binary_source::Input for BinaryInput<'_,'_>{
    fn files(&self)->[(&milvago_macos_artifact_identity::ExpectedInstalledBinary,&File);2]{[(&self.expected[0],&self.tree.files[0]),(&self.expected[1],&self.tree.files[1])]}
    fn check(&self)->Result<()>{
        self.tree.check()?;
        for(i,e)in self.expected.iter().enumerate(){if self.tree.layout.entries[i].name!=e.name()||self.tree.layout.parts[i]!=(Part{bytes:e.bytes(),sha256:*e.sha256()}){return Err(refused());}}
        Ok(())
    }
}
impl<'a> Tree<'a>{
    fn staged_for(&self,installation:&RootDirectory,operation:uuid::Uuid)->Result<()>{
        self.check()?;installation.check()?;
        let a=&self.namespace.installation.file.metadata()?;let b=&installation.file.metadata()?;
        if self.namespace.name!="release-staging"||self.layout.operation!=operation||!same_directory(a,b){return Err(refused());}
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn binary_input(&self,installation:&RootDirectory,operation:uuid::Uuid,expected:[milvago_macos_artifact_identity::ExpectedInstalledBinary;2])->Result<BinaryInput<'_,'a>>{
        use super::super::binary_source::Input;self.staged_for(installation,operation)?;
        let input=BinaryInput{tree:self,expected};input.check()?;Ok(input)
    }
    pub(in crate::proxy::policy::installation) fn review_parts(&self,installation:&RootDirectory,operation:uuid::Uuid,expected:&milvago_macos_artifact_identity::ExpectedInstalledReview)->Result<[super::super::review_bundle::Part;5]>{
        self.staged_for(installation,operation)?;
        for(i,(bytes,sha256))in expected.executable_sizes().into_iter().zip(expected.executable_sha256()).enumerate(){if self.layout.parts[3+i]!=(Part{bytes,sha256}){return Err(refused());}}
        Ok(std::array::from_fn(|i|{let p=self.layout.parts[2+i];super::super::review_bundle::Part{bytes:p.bytes,sha256:p.sha256}}))
    }
    pub(in crate::proxy::policy::installation) fn application_parts(&self,installation:&RootDirectory,operation:uuid::Uuid,expected:&milvago_macos_artifact_identity::ExpectedInstalledApplication)->Result<[super::super::application_bundle::Part;milvago_macos_artifact_identity::APPLICATION_FILES]>{
        self.staged_for(installation,operation)?;
        for(i,index)in milvago_macos_artifact_identity::APPLICATION_EXECUTABLES.into_iter().enumerate(){if self.layout.parts[7+index]!=(Part{bytes:expected.executable_sizes()[i],sha256:expected.executable_sha256()[i]}){return Err(refused());}}
        Ok(std::array::from_fn(|i|{let p=self.layout.parts[7+i];super::super::application_bundle::Part{bytes:p.bytes,sha256:p.sha256}}))
    }
    pub(in crate::proxy::policy::installation) fn incoming(installation:&'a RootDirectory,operation:uuid::Uuid,layout:Layout,lease:&impl Fn()->Result<()>)->Result<Self>{
        let namespace=Namespace::open(installation,"release-source",false,lease)?;Self::capture(namespace,operation,layout,lease)
    }
    pub(in crate::proxy::policy::installation) fn staged(installation:&'a RootDirectory,operation:uuid::Uuid,layout:Layout,lease:&impl Fn()->Result<()>)->Result<Self>{
        let namespace=Namespace::open(installation,"release-staging",false,lease)?;Self::capture(namespace,operation,layout,lease)
    }
    pub(in crate::proxy::policy::installation) fn staged_owned(installation:RootDirectory,operation:uuid::Uuid,layout:Layout,lease:&impl Fn()->Result<()>)->Result<Tree<'static>>{
        let namespace=Namespace::open_scope(Installation::Owned(installation),"release-staging",false,lease)?;
        Tree::capture(namespace,operation,layout,lease)
    }
    fn capture(namespace:Namespace<'a>,operation:uuid::Uuid,layout:Layout,lease:&impl Fn()->Result<()>)->Result<Self>{
        if operation.is_nil()||operation==uuid::Uuid::max()||operation!=layout.operation{return Err(refused());}lease()?;namespace.check()?;let operation=operation.to_string();
        let root=open(&namespace.file,&operation,true)?;let metadata=object(&root,true)?;let mut files=Vec::with_capacity(12+milvago_macos_artifact_identity::APPLICATION_NODES);let mut identities=Vec::with_capacity(12+milvago_macos_artifact_identity::APPLICATION_NODES);
        for entry in &layout.entries{lease()?;let parent=entry.parent.map_or(&root,|i|&files[i]);let file=open(parent,&entry.name,entry.part.is_none())?;identities.push(object(&file,entry.part.is_none())?);files.push(file);}
        let tree=Self{namespace,operation,root,metadata,files,identities,layout};tree.revalidate(lease)?;Ok(tree)
    }
    pub(in crate::proxy::policy::installation) fn receive<R:super::super::release_packet::Reader>(installation:&'a RootDirectory,operation:uuid::Uuid,layout:Layout,packet:&mut super::super::release_packet::Packet<R>,lease:&impl Fn()->Result<()>)->Result<Self>{
        if operation!=layout.operation||packet.operation()!=operation||packet.parts()!=layout.parts
            ||!layout.entries.iter().filter_map(|e|e.part).eq(0..FILES){return Err(refused());}
        let namespace=Namespace::open(installation,"release-source",true,lease)?;let name=operation.to_string();
        let resumed=if packet.retained_installer_payload(){existing(&namespace.file,&name,true)?}else{None};
        let (root,prefix)=match resumed{
            Some(root)=>{
                if object(&root,true)?.dev()!=namespace.metadata.dev(){return Err(refused());}
                let prefix=retained_prefix(&root,&layout,lease)?;
                (root,prefix)
            }
            None=>(mkdir(&namespace.file,&name,lease)?,Vec::new()),
        };
        let mut prefix=prefix.into_iter();
        let mut files:Vec<File>=Vec::with_capacity(12+milvago_macos_artifact_identity::APPLICATION_NODES);
        for entry in &layout.entries{
            lease()?;namespace.check()?;named(&namespace.file,&name,&root,true)?;
            let parent=entry.parent.map_or(&root,|i|&files[i]);
            let prior=prefix.next();
            let file=if let Some(index)=entry.part{
                receive_file(parent,&entry.name,index,layout.parts[index],prior,packet,lease)?
            }else if let Some(directory)=prior{
                named(parent,&entry.name,&directory,true)?;
                directory
            }else{mkdir(parent,&entry.name,lease)?};
            files.push(file);
        }
        packet.finish(lease)?;
        for file in files.iter().rev(){lease()?;sync(file)?;}lease()?;sync(&root)?;lease()?;sync(&namespace.file)?;
        let identities=files.iter().zip(&layout.entries).map(|(f,e)|object(f,e.part.is_none())).collect::<Result<Vec<_>>>()?;
        let value=Self{namespace,operation:name,metadata:object(&root,true)?,root,files,identities,layout};value.revalidate(lease)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn parts(&self)->Parts{self.layout.parts}
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.namespace.check()?;named(&self.namespace.file,&self.operation,&self.root,true)?;
        if identity(&self.metadata)!=identity(&object(&self.root,true)?){return Err(refused());}
        for(i,entry)in self.layout.entries.iter().enumerate(){
            let parent=entry.parent.map_or(&self.root,|p|&self.files[p]);named(parent,&entry.name,&self.files[i],entry.part.is_none())?;
            let m=object(&self.files[i],entry.part.is_none())?;if identity(&m)!=identity(&self.identities[i])||m.dev()!=self.metadata.dev(){return Err(refused());}
        }
        for parent in std::iter::once(None).chain(self.layout.entries.iter().enumerate().filter_map(|(i,e)|e.part.is_none().then_some(Some(i)))){
            let names=self.layout.entries.iter().filter(|e|e.parent==parent).map(|e|e.name.as_str()).collect::<Vec<_>>();
            service_layout::inventory(parent.map_or(&self.root,|i|&self.files[i]),&names)?;
        }Ok(())
    }
    pub(in crate::proxy::policy::installation) fn revalidate(&self,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check()?;for(i,e)in self.layout.entries.iter().enumerate(){if let Some(part)=e.part{hash(&self.files[i],self.layout.parts[part],lease)?;}}self.check()?;lease()
    }
    pub(in crate::proxy::policy::installation) fn copy(&self,lease:&impl Fn()->Result<()>)->Result<Self>{
        self.revalidate(lease)?;
        let installation=self.namespace.borrowed_installation()?;
        let namespace=Namespace::open(installation,"release-staging",true,lease)?;
        let root=mkdir(&namespace.file,&self.operation,lease)?;let mut output=Vec::with_capacity(12+milvago_macos_artifact_identity::APPLICATION_NODES);
        for(i,entry)in self.layout.entries.iter().enumerate(){
            lease()?;self.check()?;namespace.check()?;named(&namespace.file,&self.operation,&root,true)?;
            let parent=entry.parent.map_or(&root,|p|&output[p]);
            let file=if let Some(part)=entry.part{
                copy_file(parent,&entry.name,self.layout.parts[part],&self.files[i],lease,&||self.check())?
            }else{mkdir(parent,&entry.name,lease)?};output.push(file);
        }
        for file in output.iter().rev(){lease()?;sync(file)?;}lease()?;sync(&root)?;lease()?;sync(&namespace.file)?;self.revalidate(lease)?;
        let identities=output.iter().zip(&self.layout.entries).map(|(f,e)|object(f,e.part.is_none())).collect::<Result<Vec<_>>>()?;
        let value=Self{namespace,operation:self.operation.clone(),metadata:object(&root,true)?,root,files:output,identities,layout:Layout{operation:self.layout.operation,entries:self.layout.entries.clone(),parts:self.layout.parts}};
        value.revalidate(lease)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn receipt_witness(&self, format: WitnessFormat) -> Result<[u8; 32]> {
        if format == WitnessFormat::Legacy { return self.witness(); }
        self.check()?;
        let scope = self.namespace.volume_scope()?;
        let nodes = std::iter::once(&self.metadata).chain(&self.identities)
            .map(|metadata| VolumeNode::capture(metadata, self.namespace.metadata.dev()))
            .collect::<Result<Vec<_>>>()?;
        let result = super::super::super::digest(b"milvago.macos.release-tree.v2", &[
            self.namespace.name.as_bytes(), self.operation.as_bytes(), &scope,
            &serde_json::to_vec(&nodes)?, &serde_json::to_vec(&self.layout.parts.to_vec())?,
        ]);
        self.check()?;
        Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn witness(&self)->Result<[u8;32]>{
        self.check()?;
        let nodes=std::iter::once(&self.metadata).chain(self.identities.iter()).map(identity).collect::<Vec<_>>();
        Ok(super::super::super::digest(b"milvago.macos.release-tree.v1",&[self.namespace.name.as_bytes(),self.operation.as_bytes(),
            &serde_json::to_vec(&(self.namespace.metadata.dev(),self.namespace.metadata.ino(),self.namespace.metadata.uid(),self.namespace.metadata.gid(),self.namespace.metadata.mode()))?,
            &serde_json::to_vec(&nodes)?,&serde_json::to_vec(&self.layout.parts.to_vec())?]))
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let mut result=Ok(());for file in self.files{result=result.and(close(file));}result.and(close(self.root)).and(self.namespace.close())}
}

#[cfg(test)]std::thread_local!{static AFTER_READ:std::cell::RefCell<Option<Box<dyn FnOnce()>>>=const{std::cell::RefCell::new(None)};}
#[cfg(test)]pub(in crate::proxy::policy::installation) fn fixture_after_read(action:impl FnOnce()+'static){AFTER_READ.with(|v|assert!(v.borrow_mut().replace(Box::new(action)).is_none()));}
#[cfg(test)]fn after_read(){let action=AFTER_READ.with(|v|v.borrow_mut().take());if let Some(action)=action{action();}}
#[cfg(test)]pub(in crate::proxy::policy::installation) fn fixture_read_hook_empty()->bool{AFTER_READ.with(|v|v.borrow().is_none())}
