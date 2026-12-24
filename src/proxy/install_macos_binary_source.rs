//! Retain the two fixed private incoming files, separately from installed code.
use super::*;
use crate::protected_unix::Directory;
use milvago_macos_artifact_identity::{ExpectedInstalledBinary,inspect_binary_source};
use std::os::unix::fs::MetadataExt;
type Stamp=(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64);
fn stamp(m:&std::fs::Metadata)->Stamp{(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
pub(super) fn native(expected:&ExpectedInstalledBinary)->Result<()>{
    let observed=inspect_binary_source(expected).map_err(|_|refused())?;if !observed.matches(expected){return Err(refused());}Ok(())
}
// Both implementations retain fixed, independently admitted files. The
// publisher still checks names, topology and full hashes before exposure.
pub(super) trait Input{
    fn files(&self)->[(&ExpectedInstalledBinary,&File);2];
    fn check(&self)->Result<()>;
}
pub(super) struct Held<'a>{installation:&'a Directory,input:Directory,node:Stamp,files:Vec<File>,nodes:Vec<Stamp>,expected:[ExpectedInstalledBinary;2],started:BootstrapBudget}
impl<'a> Held<'a>{
    pub(super) fn open(installation:&'a Directory,expected:[ExpectedInstalledBinary;2],started:impl Into<BootstrapBudget>,inspect:&mut impl FnMut(&ExpectedInstalledBinary)->Result<()>,guard:&mut impl FnMut()->Result<()>)->Result<Self>{
        let started=started.into();started.check()?;
        guard()?;let input=installation.directory("binary-source",0,true)?;let m=input.metadata()?;
        if m.gid()!=0||m.mode()&0o7777!=0o700{return Err(refused());}
        let mut files=Vec::new();let mut nodes=Vec::new();
        for e in &expected{let file=input.provisioned_binary(e.name())?;nodes.push(stamp(&file.metadata()?));files.push(file);}
        let held=Self{installation,input,node:stamp(&m),files,nodes,expected,started};held.revalidate(inspect,guard)?;Ok(held)
    }
    pub(super) fn iter(&self)->impl Iterator<Item=(&ExpectedInstalledBinary,&File)>{self.expected.iter().zip(self.files.iter())}
    pub(super) fn check(&self)->Result<()>{
        self.started.check()?;
        let current=self.installation.directory("binary-source",0,true)?;
        if !current.same_directory(&self.input)?||stamp(&current.metadata()?)!=self.node{return Err(refused());}
        for(index,e)in self.expected.iter().enumerate(){let named=current.provisioned_binary(e.name())?;
            if stamp(&named.metadata()?)!=self.nodes[index]||stamp(&crate::protected_unix::acl_metadata(&self.files[index])?)!=self.nodes[index]{return Err(refused());}
        }Ok(())
    }
    pub(super) fn revalidate(&self,inspect:&mut impl FnMut(&ExpectedInstalledBinary)->Result<()>,guard:&mut impl FnMut()->Result<()>)->Result<()>{
        for(e,file)in self.iter(){guard()?;self.check()?;service_artifacts::hash(file,e,self.started)?;inspect(e)?;guard()?;self.check()?;service_artifacts::hash(file,e,self.started)?;}guard()?;self.check()
    }
    pub(super) fn close(self)->Result<()>{let mut closed=Ok(());for file in self.files{closed=closed.and(files::close(file));}closed.and(self.input.close().map_err(Into::into))}
}
impl Input for Held<'_>{
    fn files(&self)->[(&ExpectedInstalledBinary,&File);2]{[(&self.expected[0],&self.files[0]),(&self.expected[1],&self.files[1])]}
    fn check(&self)->Result<()>{self.check()}
}
