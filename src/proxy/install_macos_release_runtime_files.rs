//! Closed runtime/bootstrap moves; originals are never overwritten or removed.
use super::*;
pub(in crate::proxy::policy::installation) const RUNTIME_NEXT:&str=".release-runtime.next";
pub(in crate::proxy::policy::installation) const RUNTIME_OLD:&str=".release-runtime.original";
pub(in crate::proxy::policy::installation) const BOOTSTRAP_NEXT:&str=".release-bootstrap.next";
pub(in crate::proxy::policy::installation) const BOOTSTRAP_OLD:&str=".release-bootstrap.original";
// A parent cannot refresh its recorded locator from a child's report. Retain
// the actual object and allow ctime to change only for these fixed rename roles.
pub(in crate::proxy::policy::installation) struct Held{record:Record}
impl Held{
    pub(in crate::proxy::policy::installation) fn open(parent:&RootDirectory,name:&'static str,expected:&[u8])->Result<Self>{
        let record=parent.record_exact(name,16384,if parent.private{0o600}else{0o644})?;
        if !Self::allowed(record.private,name)||record.bytes()!=expected{let closed=record.close();return Err::<(),_>(refused()).and(closed).and_then(|_|Err(refused()));}
        let value=Self{record};value.check(parent)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn capture(record:&Record,parent:&RootDirectory)->Result<Self>{
        record.check_bytes(parent)?;
        if !Self::allowed(record.private,record.name)||record.bytes().len()>16384{return Err(refused());}
        let value=Self{record:record.duplicate()?};value.check(parent)?;Ok(value)
    }
    fn allowed(private:bool,name:&str)->bool{
        if private{matches!(name,"runtime-bootstrap.json"|BOOTSTRAP_NEXT|BOOTSTRAP_OLD)}
        else{matches!(name,"runtime.json"|RUNTIME_NEXT|RUNTIME_OLD)}
    }
    pub(in crate::proxy::policy::installation) fn check(&self,parent:&RootDirectory)->Result<()>{
        use std::os::unix::fs::FileExt;
        let r=&self.record;parent.check()?;
        let stable=|m:&Metadata|(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec());
        let before=r.file.metadata()?;protected_unix::acl_deny_only(r.file.as_raw_fd())?;
        if parent.private!=r.private||!before.is_file()||before.uid()!=0||before.gid()!=0||before.nlink()!=1
            ||before.mode()&0o7777!=(if r.private{0o600}else{0o644})||stable(&before)!=stable(&r.metadata){return Err(refused());}
        let mut at=0;let mut bytes=[0;4096];
        while at<r.bytes.len(){let n=(r.bytes.len()-at).min(bytes.len());let got=r.file.read_at(&mut bytes[..n],at as u64)?;
            if got==0||got>n||bytes[..got]!=r.bytes[at..at+got]{return Err(refused());}at+=got;}
        let mut extra=[0];if r.file.read_at(&mut extra,at as u64)?!=0{return Err(refused());}
        protected_unix::acl_deny_only(r.file.as_raw_fd())?;if stable(&before)!=stable(&r.file.metadata()?){return Err(refused());}
        parent.check()
    }
    pub(in crate::proxy::policy::installation) fn at(&self,parent:&RootDirectory,name:&'static str)->Result<()>{
        self.check(parent)?;if !Self::allowed(self.record.private,name){return Err(refused());}
        let named=parent.record_exact(name,16384,if self.record.private{0o600}else{0o644})?;
        let checked=if named.persistent==self.record.persistent&&named.bytes()==self.record.bytes(){Ok(())}else{Err(refused())};
        let closed=named.close();checked.and(closed)?;self.check(parent)
    }
    pub(in crate::proxy::policy::installation) fn witness(&self)->[u8;32]{self.record.witness()}
    // Commit records bind final role names; the parent's original anchor stays
    // unchanged. Project only after observing this same object at that role.
    pub(in crate::proxy::policy::installation) fn named_witness(&self,parent:&RootDirectory,name:&'static str)->Result<[u8;32]>{
        self.at(parent,name)?;
        let value=crate::proxy::policy::digest(b"milvago.macos.preparation-record.v2",&[name.as_bytes(),&self.record.persistent.volume,&self.record.persistent.inode.to_be_bytes(),self.record.bytes()]);
        self.at(parent,name)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{self.record.close()}
}
pub(in crate::proxy::policy::installation) fn name(record:&Record)->&'static str{record.name}
pub(in crate::proxy::policy::installation) fn parent_read_roots(public:&RootDirectory,installation:&RootDirectory)->Result<()>{
    public.check()?;installation.check()?;if public.private||!installation.private{return Err(refused());}Ok(())
}
// Only the two actual original slots can project their pre-rename witness.
// This exposes data, never a descriptor, arbitrary name or active binding.
pub(in crate::proxy::policy::installation) fn original_witness(record:&Record)->Result<[u8;32]>{
    let name=match(record.private,record.name){(false,RUNTIME_OLD)=>"runtime.json",(true,BOOTSTRAP_OLD)=>"runtime-bootstrap.json",_=>return Err(refused())};
    Ok(super::super::super::digest(b"milvago.macos.preparation-record.v2",&[name.as_bytes(),&record.persistent.volume,&record.persistent.inode.to_be_bytes(),record.bytes()]))
}
pub(in crate::proxy::policy::installation) fn move_record(parent:&RootDirectory,record:&mut Record,to:&'static str,
    lease:&impl Fn()->Result<()>)->Result<()>{
    let allowed=if parent.private{matches!((record.name,to),("runtime-bootstrap.json",BOOTSTRAP_OLD)|(BOOTSTRAP_NEXT,"runtime-bootstrap.json")|("runtime-bootstrap.json",BOOTSTRAP_NEXT)|(BOOTSTRAP_OLD,"runtime-bootstrap.json"))}
        else{matches!((record.name,to),("runtime.json",RUNTIME_OLD)|(RUNTIME_NEXT,"runtime.json")|("runtime.json",RUNTIME_NEXT)|(RUNTIME_OLD,"runtime.json"))};
    if !allowed{return Err(refused());}
    parent.check()?;record.check_bytes(parent)?;
    let metadata=protected_unix::acl_metadata(&record.file)?;let mode=if parent.private{0o600}else{0o644};
    if metadata.uid()!=0||metadata.gid()!=0||metadata.mode()&0o7777!=mode||metadata.nlink()!=1||parent.has_entry(to)?{return Err(refused());}
    let from=std::ffi::CString::new(record.name)?;let target=std::ffi::CString::new(to)?;
    lease()?;
    #[cfg(target_os="macos")]
    let moved=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let moved=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let moved=-1;
    if moved!=0{return Err(std::io::Error::last_os_error().into());}
    // Record the actual move before any fallible observation or durability
    // check. A later failure leaves the public fence and original object intact.
    record.name=to;record.metadata=protected_unix::acl_metadata(&record.file)?;
    record.check_bytes(parent)?;record.durable(parent)?;record.check_bytes(parent)?;lease()
}
