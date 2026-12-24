//! Retained prepared job bundle replacement. This never publishes a launchd
//! discovery path, bootstraps a job or treats a publication receipt as authority.
use super::*;
const ORIGINAL:&str=".release-service-jobs.original";
const ORIGINAL_INTENT:&str=".release-service-jobs-intent.original";
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Prepared,Applied,Restored,Failed}
struct Original{root:RootDirectory,metadata:Metadata,files:[File;3],nodes:[Metadata;3],intent:Record,bundle:Bundle,value:Publication,name:&'static str}
impl Original{
    fn open(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],bundle:Bundle)->Result<Self>{
        #[cfg(target_os="macos")]let root=RootDirectory::open(&public.path.join(NAME),false)?;
        #[cfg(all(test,target_os="linux"))]let root=RootDirectory::strict_fixture(&public.path.join(NAME),false)?;
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]return Err(refused());
        let names=bundle.files().map(|(n,_)|n).chain(std::iter::once(RECEIPT)).collect::<Vec<_>>();super::super::service_layout::inventory(&root.file,&names)?;
        let mut files=Vec::with_capacity(3);let mut nodes=Vec::with_capacity(3);
        for n in names{let f=root.directory.open_regular(n,crate::proxy::service_jobs::LIMIT,false)?;nodes.push(protected_unix::acl_metadata(&f)?);files.push(f);}
        let files:[File;3]=files.try_into().map_err(|_|refused())?;let nodes:[Metadata;3]=nodes.try_into().map_err(|_|refused())?;let metadata=protected_unix::acl_metadata(&root.file)?;
        let value=crate::proxy::service_jobs::verify_tree(root.directory(),&bundle)?;let intent=installation.record_exact(INTENT,4096,0o600)?;
        if intent.bytes()!=serde_json::to_vec(&Intent{schema:1,source,context:bundle.context(),bundle:bundle.commitment()})?||value.intent_sha256!=crate::sha256_hex(intent.bytes()){return Err(refused());}
        let result=Self{root,metadata,files,nodes,intent,bundle,value,name:NAME};result.check(public,installation)?;Ok(result)
    }
    fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        public.check()?;self.root.check()?;self.intent.check_bytes(installation)?;tls::named(public,self.name,&self.root.file,0,0,0o755)?;
        if identity(&protected_unix::acl_metadata(&self.root.file)?)!=identity(&self.metadata)||crate::proxy::service_jobs::verify_tree(self.root.directory(),&self.bundle)?!=self.value{return Err(refused());}
        let names=self.bundle.files().map(|(n,_)|n).chain(std::iter::once(RECEIPT)).collect::<Vec<_>>();super::super::service_layout::inventory(&self.root.file,&names)?;
        for(i,n)in names.into_iter().enumerate(){let file=self.root.directory.open_regular(n,crate::proxy::service_jobs::LIMIT,false)?;
            let m=protected_unix::acl_metadata(&self.files[i])?;let result=if identity(&m)!=identity(&self.nodes[i])||identity(&protected_unix::acl_metadata(&file)?)!=identity(&m)||m.uid()!=0||m.gid()!=0||m.nlink()!=1||m.mode()&0o7777!=0o644{Err(refused())}else{Ok(())};result.and(close(file))?;
        }Ok(())
    }
    fn close(self)->Result<()>{let[a,b,c]=self.files;close(a).and(close(b)).and(close(c)).and(self.intent.close()).and(self.root.close())}
}
// A retained observation of the installed prepared bundle. It exposes neither
// the producer's move methods nor a launchd publication/start capability.
pub(in crate::proxy::policy::installation) struct Observed{original:Original,started:super::super::super::BootstrapBudget}
impl Observed{
    pub(in crate::proxy::policy::installation) fn current_namespace(public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        public.check()?;installation.check()?;
        for(root,names)in [(public,vec![STAGE,NEXT]),(installation,vec![NEXT_INTENT])]{for name in names{if root.has_entry(name)?{return Err(refused());}}}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn open(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],bundle:Bundle,started:super::super::super::BootstrapBudget,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;started.check()?;let original=Original::open(public,installation,source,bundle)?;
        let value=Self{original,started};let result=value.check(public,installation).and_then(|_|{guard()?;lease()?;value.check(public,installation)});
        match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close(public,installation)).and_then(|_|Err(refused()))}
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{self.started.check()?;self.original.check(public,installation)?;self.started.check()}
    pub(in crate::proxy::policy::installation) fn witness(&self,public:&RootDirectory,installation:&RootDirectory)->Result<[u8;32]>{
        self.check(public,installation)?;let value=super::super::super::super::digest(b"milvago.macos.release-parent-jobs.v1",&[&self.original.intent.witness(),&serde_json::to_vec(&self.original.value)?,&self.original.bundle.context(),&self.original.bundle.commitment()]);
        self.check(public,installation)?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{let checked=self.check(public,installation);checked.and(self.original.close()).and(self.started.check())}
}
fn move_intent(installation:&RootDirectory,record:&mut Record,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    if !matches!((record.name,to),(INTENT,ORIGINAL_INTENT)|(ORIGINAL_INTENT,INTENT)|(NEXT_INTENT,INTENT)|(INTENT,NEXT_INTENT)){return Err(refused());}
    record.check_bytes(installation)?;let m=protected_unix::acl_metadata(&record.file)?;
    if !installation.private||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o600||m.nlink()!=1||installation.has_entry(to)?{return Err(refused());}
    let from=std::ffi::CString::new(record.name)?;let target=std::ffi::CString::new(to)?;lease()?;
    #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(installation.file.as_raw_fd(),from.as_ptr(),installation.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(installation.file.as_raw_fd(),from.as_ptr(),installation.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
    if moved!=0{return Err(std::io::Error::last_os_error().into());}record.name=to;record.metadata=protected_unix::acl_metadata(&record.file)?;record.check_bytes(installation)?;record.durable(installation)?;lease()
}
fn move_tree(public:&RootDirectory,root:&mut RootDirectory,name:&mut &'static str,metadata:Option<&mut Metadata>,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
    if !matches!((*name,to),(NAME,ORIGINAL)|(ORIGINAL,NAME)|(NEXT,NAME)|(NAME,NEXT)){return Err(refused());}
    root.check()?;tls::named(public,name,&root.file,0,0,0o755)?;if public.has_entry(to)?{return Err(refused());}let before=protected_unix::acl_metadata(&root.file)?;
    if metadata.as_deref().is_some_and(|expected|identity(expected)!=identity(&before)){return Err(refused());}
    let from=std::ffi::CString::new(*name)?;let target=std::ffi::CString::new(to)?;lease()?;
    #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(public.file.as_raw_fd(),from.as_ptr(),public.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(public.file.as_raw_fd(),from.as_ptr(),public.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
    if moved!=0{return Err(std::io::Error::last_os_error().into());}*name=to;root.path=public.path.join(to);let current=protected_unix::acl_metadata(&root.file)?;
    if let Some(metadata)=metadata{*metadata=current.clone();}
    if current.dev()!=before.dev()||current.ino()!=before.ino()||current.uid()!=before.uid()||current.gid()!=before.gid()||current.mode()!=before.mode(){return Err(refused());}
    root.check()?;tls::named(public,to,&root.file,0,0,0o755)?;sync(&root.file)?;sync(&public.file)?;lease()
}
pub(in crate::proxy::policy::installation) struct Replacement{original:Original,next:Published,current:Bundle,state:State,started:super::super::super::BootstrapBudget}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn prepare(public:&RootDirectory,installation:&RootDirectory,sources:[[u8;32];2],previous:Bundle,current:Bundle,
        started:super::super::super::BootstrapBudget,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;started.check()?;
        if sources.contains(&[0;32]){return Err(refused());}
        for(root,names)in [(public,vec![ORIGINAL,NEXT,STAGE]),(installation,vec![ORIGINAL_INTENT,NEXT_INTENT])]{for n in names{if root.has_entry(n)?{return Err(refused());}}}
        let original=Original::open(public,installation,sources[0],previous)?;
        let checked=||{guard()?;original.check(public,installation)?;started.check()?;lease()};
        let next=publish_into(public,installation,sources[1],&current,&checked,lease,Destination::Release)?;checked()?;next.check_at(public,installation,&current)?;
        let result=Self{original,next,current,state:State::Prepared,started};result.check(public,installation)?;lease()?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{self.started.check()?;self.original.check(public,installation)?;self.next.check_at(public,installation,&self.current)?;self.started.check()}
    fn guarded(&self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{self.check(public,installation)?;guard()?;self.check(public,installation)?;lease()}
    pub(in crate::proxy::policy::installation) fn apply(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared{return Err(refused());}self.state=State::Failed;self.guarded(public,installation,guard,lease)?;
        move_intent(installation,&mut self.original.intent,ORIGINAL_INTENT,lease)?;self.guarded(public,installation,guard,lease)?;
        move_tree(public,&mut self.original.root,&mut self.original.name,Some(&mut self.original.metadata),ORIGINAL,lease)?;self.guarded(public,installation,guard,lease)?;
        move_tree(public,&mut self.next.stage,&mut self.next.name,None,NAME,lease)?;self.guarded(public,installation,guard,lease)?;
        move_intent(installation,&mut self.next.intent,INTENT,lease)?;self.guarded(public,installation,guard,lease)?;self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,public:&RootDirectory,installation:&RootDirectory,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state==State::Restored{return self.guarded(public,installation,guard,lease);}self.state=State::Failed;self.guarded(public,installation,guard,lease)?;
        if self.next.intent.name==INTENT{move_intent(installation,&mut self.next.intent,NEXT_INTENT,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.next.name==NAME{move_tree(public,&mut self.next.stage,&mut self.next.name,None,NEXT,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.original.name==ORIGINAL{move_tree(public,&mut self.original.root,&mut self.original.name,Some(&mut self.original.metadata),NAME,lease)?;self.guarded(public,installation,guard,lease)?;}
        if self.original.intent.name==ORIGINAL_INTENT{move_intent(installation,&mut self.original.intent,INTENT,lease)?;self.guarded(public,installation,guard,lease)?;}
        self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{let checked=self.check(public,installation);checked.and(self.original.close()).and(self.next.close()).and(self.started.check())}
}
