//! Retained Review bundle and receipt replacement using the initial copier.
//! Every original is retained; these objects cannot activate a user helper.
use super::*;
use milvago_macos_artifact_identity::ExpectedInstalledReview;
const ORIGINAL:&str=".release-review.original";
const ORIGINAL_INTENT:&str=".release-review-intent.original";
const ORIGINAL_COMPLETE:&str=".release-review-complete.original";
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Prepared,Applied,Restored,Failed}
struct Original{tree:Tree,parts:[Part;5],name:&'static str}
impl Original{
    fn open(public:&RootDirectory,expected:&ExpectedInstalledReview,started:super::super::super::BootstrapBudget)->Result<Self>{
        #[cfg(target_os="macos")]let root=RootDirectory::open(&public.path.join(APP),false)?;
        #[cfg(all(test,target_os="linux"))]let root=RootDirectory::strict_fixture(&public.path.join(APP),false)?;
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]return Err(refused());
        let mut files:Vec<File>=Vec::new();let mut nodes=Vec::new();
        for i in 0..8{let file=descriptor(if PARENTS[i]<0{&root.file}else{&files[PARENTS[i]as usize]},i)?;nodes.push(protected_unix::acl_metadata(&file)?);files.push(file);}
        let fds:[i32;8]=std::array::from_fn(|i|files[i].as_raw_fd());
        if unsafe{mlv_review_installed_tree_valid(root.file.as_raw_fd(),fds.as_ptr())}!=1{return Err(refused());}
        let mut parts=[Part{bytes:0,sha256:[0;32]};5];
        for(i,part)in parts.iter_mut().enumerate(){
            let file=&files[3+i];let before=protected_unix::acl_metadata(file)?;let mut h=Sha256::new();let mut offset=0;let mut buffer=[0;65536];
            while offset<before.len(){started.check()?;let size=(before.len()-offset).min(buffer.len()as u64)as usize;let n=file.read_at(&mut buffer[..size],offset)?;if n==0{return Err(refused());}h.update(&buffer[..n]);offset+=n as u64;}
            let mut extra=[0];if file.read_at(&mut extra,offset)?!=0||identity(&before)!=identity(&protected_unix::acl_metadata(file)?){return Err(refused());}
            *part=Part{bytes:before.len(),sha256:h.finalize().into()};
        }
        for(i,(bytes,sha256))in expected.executable_sizes().into_iter().zip(expected.executable_sha256()).enumerate(){if parts[1+i]!=(Part{bytes,sha256}){return Err(refused());}}
        let directory=protected_unix::acl_metadata(&root.file)?;let tree=Tree{root,files,nodes,directory,private:false,started};
        let value=Self{tree,parts,name:APP};value.check(public)?;Ok(value)
    }
    fn check(&self,public:&RootDirectory)->Result<()>{public.check()?;tls::named(public,self.name,&self.tree.root.file,0,0,0o755)?;self.tree.check(&self.parts)}
}
fn exclusive(parent:&RootDirectory,from:&'static str,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    let allowed=if parent.private{matches!((from,to),(INTENT,ORIGINAL_INTENT)|(ORIGINAL_INTENT,INTENT)|(NEXT_INTENT,INTENT)|(INTENT,NEXT_INTENT)|
        (COMPLETE,ORIGINAL_COMPLETE)|(ORIGINAL_COMPLETE,COMPLETE)|(NEXT_COMPLETE,COMPLETE)|(COMPLETE,NEXT_COMPLETE))}
        else{matches!((from,to),(APP,ORIGINAL)|(ORIGINAL,APP)|(NEXT,APP)|(APP,NEXT))};
    if !allowed{return Err(refused());}parent.check()?;
    if if !parent.private&&to==APP{parent.review_bundle_present()?}else{parent.has_entry(to)?}{return Err(refused());}
    let from=std::ffi::CString::new(from)?;let to=std::ffi::CString::new(to)?;lease()?;
    #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),to.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
    if moved!=0{return Err(std::io::Error::last_os_error().into());}Ok(())
}
fn move_record(parent:&RootDirectory,record:&mut Record,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    record.check_bytes(parent)?;let m=protected_unix::acl_metadata(&record.file)?;
    if !parent.private||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o600||m.nlink()!=1{return Err(refused());}
    exclusive(parent,record.name,to,lease)?;record.name=to;record.metadata=protected_unix::acl_metadata(&record.file)?;record.check_bytes(parent)?;record.durable(parent)?;lease()
}
fn move_tree(public:&RootDirectory,tree:&mut Tree,name:&mut &'static str,to:&'static str,parts:&[Part;5],lease:&impl Fn()->Result<()>)->Result<()>{
    tree.check(parts)?;tls::named(public,name,&tree.root.file,0,0,0o755)?;let before=protected_unix::acl_metadata(&tree.root.file)?;
    exclusive(public,name,to,lease)?;*name=to;tree.root.path=public.path.join(to);tree.directory=protected_unix::acl_metadata(&tree.root.file)?;
    if tree.directory.dev()!=before.dev()||tree.directory.ino()!=before.ino()||tree.directory.uid()!=before.uid()||tree.directory.gid()!=before.gid()||tree.directory.mode()!=before.mode(){return Err(refused());}
    tree.check(parts)?;tls::named(public,to,&tree.root.file,0,0,0o755)?;sync(&tree.root.file)?;sync(&public.file)?;lease()
}
pub(in crate::proxy::policy::installation) struct Replacement{original:Original,receipts:[Record;2],next:Published,parts:[Part;5],state:State,started:super::super::super::BootstrapBudget}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn prepare(public:&RootDirectory,installation:&RootDirectory,stamp:[u8;32],old:&ExpectedInstalledReview,input:&mut impl Input,parts:[Part;5],
        started:super::super::super::BootstrapBudget,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;
        for(root,names)in [(public,vec![ORIGINAL,NEXT,STAGE]),(installation,vec![ORIGINAL_INTENT,ORIGINAL_COMPLETE,NEXT_INTENT,NEXT_COMPLETE])]{for name in names{if root.has_entry(name)?{return Err(refused());}}}
        let original=Original::open(public,old,started)?;let receipts=[installation.record_exact(INTENT,4096,0o600)?,installation.record_exact(COMPLETE,4096,0o600)?];
        if input.parts()!=parts{return Err(refused());}
        let checked=||{guard()?;original.check(public)?;for r in &receipts{r.check_bytes(installation)?;}lease()};
        let next=publish_into(public,installation,stamp,input,&parts,started,&checked,|_|lease(),Destination::Release)?;
        checked()?;input.check()?;next.complete(public,installation,&parts,&checked)?;checked()?;input.revalidate()?;checked()?;
        let value=Self{original,receipts,next,parts,state:State::Prepared,started};value.check(public,installation)?;lease()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        self.started.check()?;self.original.check(public)?;for r in &self.receipts{r.check_bytes(installation)?;}self.next.check(public,installation,&self.parts)?;self.started.check()
    }
    fn guarded(&self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{self.check(public,installation)?;guard()?;self.check(public,installation)?;lease()}
    pub(in crate::proxy::policy::installation) fn apply(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>,inspect:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared{return Err(refused());}self.state=State::Failed;self.guarded(public,installation,guard,lease)?;
        for(i,name)in [ORIGINAL_INTENT,ORIGINAL_COMPLETE].into_iter().enumerate(){move_record(installation,&mut self.receipts[i],name,lease)?;self.guarded(public,installation,guard,lease)?;}
        move_tree(public,&mut self.original.tree,&mut self.original.name,ORIGINAL,&self.original.parts,lease)?;self.guarded(public,installation,guard,lease)?;
        move_tree(public,&mut self.next.tree,&mut self.next.name,APP,&self.parts,lease)?;self.guarded(public,installation,guard,lease)?;
        move_record(installation,&mut self.next.intent,INTENT,lease)?;self.guarded(public,installation,guard,lease)?;
        move_record(installation,self.next.completion.get_mut().ok_or_else(refused)?,COMPLETE,lease)?;self.guarded(public,installation,guard,lease)?;
        inspect()?;self.guarded(public,installation,guard,lease)?;self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state==State::Restored{return self.guarded(public,installation,guard,lease);}self.state=State::Failed;self.guarded(public,installation,guard,lease)?;
        if self.next.completion.get().ok_or_else(refused)?.name==COMPLETE{move_record(installation,self.next.completion.get_mut().ok_or_else(refused)?,NEXT_COMPLETE,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next.intent.name==INTENT{move_record(installation,&mut self.next.intent,NEXT_INTENT,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next.name==APP{move_tree(public,&mut self.next.tree,&mut self.next.name,NEXT,&self.parts,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.original.name==ORIGINAL{move_tree(public,&mut self.original.tree,&mut self.original.name,APP,&self.original.parts,lease)?;self.guarded(public,installation,guard,lease)?;}
        for(i,name)in [INTENT,COMPLETE].into_iter().enumerate(){if self.receipts[i].name!=name{move_record(installation,&mut self.receipts[i],name,lease)?;self.guarded(public,installation,guard,lease)?;}}
        self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        let checked=self.check(public,installation);let original=self.original.tree.close();let[a,b]=self.receipts;checked.and(original).and(a.close()).and(b.close()).and(self.next.close()).and(self.started.check())
    }
}
