//! Retained two-binary replacement. Prepare alongside the installed pair;
//! move only fixed exclusive names, retaining every original for hot rollback.
use super::*;
const ORIGINAL:&str=".release-bin.original";
const ORIGINAL_INTENT:&str=".release-binaries-intent.original";
const ORIGINAL_COMPLETE:&str=".release-binaries-complete.original";
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Prepared,Applied,Restored,Failed}
struct Original{bin:RootDirectory,directory:Metadata,files:[File;2],nodes:[Metadata;2],expected:[ExpectedInstalledBinary;2],name:&'static str}
impl Original{
    fn open(public:&RootDirectory,expected:[ExpectedInstalledBinary;2],started:super::super::super::BootstrapBudget)->Result<Self>{
        let bin=tls::child(public,"bin",false)?;let directory=protected_unix::acl_metadata(&bin.file)?;
        let files=[bin.directory.installed_executable(expected[0].name())?,bin.directory.installed_executable(expected[1].name())?];
        let nodes=[protected_unix::acl_metadata(&files[0])?,protected_unix::acl_metadata(&files[1])?];
        let value=Self{bin,directory,files,nodes,expected,name:"bin"};value.check(public,started)?;Ok(value)
    }
    fn check(&self,public:&RootDirectory,started:super::super::super::BootstrapBudget)->Result<()>{
        public.check()?;self.bin.check()?;tls::named(public,self.name,&self.bin.file,0,0,0o755)?;
        if identity(&protected_unix::acl_metadata(&self.bin.file)?)!=identity(&self.directory){return Err(refused());}
        super::super::service_layout::inventory(&self.bin.file,&self.expected.each_ref().map(|e|e.name()))?;
        for(i,e)in self.expected.iter().enumerate(){
            let named=self.bin.directory.installed_executable(e.name())?;
            let m=protected_unix::acl_metadata(&self.files[i])?;
            let checked=if !m.is_file()||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o755||m.nlink()!=1||identity(&m)!=identity(&self.nodes[i])
                ||identity(&protected_unix::acl_metadata(&named)?)!=identity(&m){Err(refused())}else{super::super::super::service_artifacts::hash(&self.files[i],e,started)};
            checked.and(close(named))?;
        }started.check()
    }
    fn close(self)->Result<()>{let [a,b]=self.files;close(a).and(close(b)).and(self.bin.close())}
}
// Private callers choose only the closed role pairs below. There is no path
// accepted from a request and no observer between the pure lease and rename.
fn exclusive(parent:&RootDirectory,from:&'static str,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    let allowed=if parent.private{matches!((from,to),
        (INTENT,ORIGINAL_INTENT)|(ORIGINAL_INTENT,INTENT)|(NEXT_INTENT,INTENT)|(INTENT,NEXT_INTENT)|
        (COMPLETE,ORIGINAL_COMPLETE)|(ORIGINAL_COMPLETE,COMPLETE)|(NEXT_COMPLETE,COMPLETE)|(COMPLETE,NEXT_COMPLETE))}
        else{matches!((from,to),("bin",ORIGINAL)|(ORIGINAL,"bin")|(NEXT,"bin")|("bin",NEXT))};
    if !allowed{return Err(refused());}parent.check()?;if parent.has_entry(to)?{return Err(refused());}
    let from=std::ffi::CString::new(from)?;let to=std::ffi::CString::new(to)?;lease()?;
    #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
    if moved!=0{return Err(std::io::Error::last_os_error().into());}Ok(())
}
fn move_record(parent:&RootDirectory,record:&mut Record,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    record.check_bytes(parent)?;let m=protected_unix::acl_metadata(&record.file)?;
    if !parent.private||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o600||m.nlink()!=1{return Err(refused());}
    exclusive(parent,record.name,to,lease)?;record.name=to;
    record.metadata=protected_unix::acl_metadata(&record.file)?;record.check_bytes(parent)?;record.durable(parent)?;lease()
}
fn move_directory(public:&RootDirectory,bin:&mut RootDirectory,metadata:&mut Metadata,name:&mut &'static str,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    bin.check()?;tls::named(public,name,&bin.file,0,0,0o755)?;
    let before=protected_unix::acl_metadata(&bin.file)?;if identity(&before)!=identity(metadata){return Err(refused());}
    exclusive(public,name,to,lease)?;
    // Track the successful move before fallible durability/metadata work.
    *name=to;bin.path=public.path.join(to);*metadata=protected_unix::acl_metadata(&bin.file)?;
    if metadata.dev()!=before.dev()||metadata.ino()!=before.ino()||metadata.uid()!=before.uid()||metadata.gid()!=before.gid()||metadata.mode()!=before.mode(){return Err(refused());}
    bin.check()?;tls::named(public,to,&bin.file,0,0,0o755)?;sync(&bin.file)?;sync(&public.file)?;lease()
}
pub(in crate::proxy::policy::installation) struct Replacement{
    original:Original,receipts:[Record;2],next:Published,expected:[ExpectedInstalledBinary;2],started:super::super::super::BootstrapBudget,state:State,
}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn prepare(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],old:[ExpectedInstalledBinary;2],input:&impl Input,
        started:super::super::super::BootstrapBudget,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;public.check()?;installation.check()?;
        for(root,names)in [(public,vec![ORIGINAL,NEXT,STAGE]),(installation,vec![ORIGINAL_INTENT,ORIGINAL_COMPLETE,NEXT_INTENT,NEXT_COMPLETE])]{
            for name in names{if root.has_entry(name)?{return Err(refused());}}
        }
        let original=Original::open(public,old,started)?;
        let receipts=[installation.record_exact(INTENT,4096,0o600)?,installation.record_exact(COMPLETE,4096,0o600)?];
        let expected=input.files().map(|(e,_)|e.clone());
        let checked=||{guard()?;original.check(public,started)?;for r in &receipts{r.check_bytes(installation)?;}input.check()?;lease()};
        let next=publish_into(public,installation,source,input,started,&checked,|_|lease(),Destination::Release)?;
        checked()?;next.complete(public,installation,&expected,&checked)?;checked()?;
        let value=Self{original,receipts,next,expected,started,state:State::Prepared};value.check(public,installation)?;lease()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        self.started.check()?;self.original.check(public,self.started)?;
        for r in &self.receipts{r.check_bytes(installation)?;}
        self.next.check(public,installation,&self.expected)?;
        for(i,e)in self.expected.iter().enumerate(){super::super::super::service_artifacts::hash(&self.next.files[i],e,self.started)?;}
        self.started.check()
    }
    fn guarded(&self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        self.check(public,installation)?;guard()?;self.check(public,installation)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn apply(&mut self,public:&RootDirectory,installation:&RootDirectory,
        guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>,inspect:&impl Fn(&ExpectedInstalledBinary)->Result<()>)->Result<()>{
        if self.state!=State::Prepared{return Err(refused());}self.state=State::Failed;
        self.guarded(public,installation,guard,lease)?;
        for(index,name)in [ORIGINAL_INTENT,ORIGINAL_COMPLETE].into_iter().enumerate(){
            move_record(installation,&mut self.receipts[index],name,lease)?;self.guarded(public,installation,guard,lease)?;
        }
        move_directory(public,&mut self.original.bin,&mut self.original.directory,&mut self.original.name,ORIGINAL,lease)?;self.guarded(public,installation,guard,lease)?;
        move_directory(public,&mut self.next.bin,&mut self.next.directory,&mut self.next.name,"bin",lease)?;self.guarded(public,installation,guard,lease)?;
        move_record(installation,&mut self.next.intent,INTENT,lease)?;self.guarded(public,installation,guard,lease)?;
        move_record(installation,self.next.completion.get_mut().ok_or_else(refused)?,COMPLETE,lease)?;self.guarded(public,installation,guard,lease)?;
        for e in &self.expected{inspect(e)?;self.guarded(public,installation,guard,lease)?;}
        self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        // Runtime rollback can be interrupted after this code has already
        // been restored. Recheck these same retained objects without moving
        // them again; never reopen/adopt a closed or reconstructed transaction.
        if self.state==State::Restored{return self.guarded(public,installation,guard,lease);}self.state=State::Failed;self.guarded(public,installation,guard,lease)?;
        if self.next.completion.get().ok_or_else(refused)?.name==COMPLETE{move_record(installation,self.next.completion.get_mut().ok_or_else(refused)?,NEXT_COMPLETE,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next.intent.name==INTENT{move_record(installation,&mut self.next.intent,NEXT_INTENT,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next.name=="bin"{move_directory(public,&mut self.next.bin,&mut self.next.directory,&mut self.next.name,NEXT,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.original.name==ORIGINAL{move_directory(public,&mut self.original.bin,&mut self.original.directory,&mut self.original.name,"bin",lease)?;self.guarded(public,installation,guard,lease)?;}
        for(index,name)in [INTENT,COMPLETE].into_iter().enumerate(){if self.receipts[index].name!=name{move_record(installation,&mut self.receipts[index],name,lease)?;self.guarded(public,installation,guard,lease)?;}}
        self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        let checked=self.check(public,installation);let original=self.original.close();let[a,b]=self.receipts;
        checked.and(original).and(a.close()).and(b.close()).and(self.next.close()).and(self.started.check())
    }
}
