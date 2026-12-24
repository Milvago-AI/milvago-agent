//! Rebind versioned resource receipts without creating, reclaiming or replacing
//! any delegated node. The previous stage node remains historical data.
use super::*;
use super::super::super::RetainedRuntime;
pub(super) const NEXT:[&str;4]=[".release-layout-intent.next",".release-layout-prepared.next",".release-layout-delegated.next",".release-layout-complete.next"];
pub(super) const ORIGINAL:[&str;4]=[".release-layout-intent.original",".release-layout-prepared.original",".release-layout-delegated.original",".release-layout-complete.original"];
pub(super) const NEXT_PUBLIC:&str=".release-layout.next";
pub(super) const ORIGINAL_PUBLIC:&str=".release-layout.original";
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Prepared,Applied,Restored,Failed}
pub(in crate::proxy::policy::installation) struct Replacement{
    root:RootDirectory,journal:RootDirectory,kind:Kind,uid:u32,value:Receipt,
    old:[Record;4],next:[Record;4],old_public:Record,next_public:Record,
    started:super::super::super::BootstrapBudget,state:State,
}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn kind_uid(&self)->(Kind,u32){(self.kind,self.uid)}
    fn scan(&self)->Result<()>{
        let tree=Tree::scan(self.root.reopen()?,&self.value,false,self.kind)?;tree.close()
    }
    pub(in crate::proxy::policy::installation) fn prepare(public:&RootDirectory,installation:&RootDirectory,kind:Kind,uid:u32,gid:u32,identity:Option<[u8;32]>,sources:[[u8;32];2],
        old_runtime:&[u8],retained:&RetainedRuntime<'_>,current_runtime:[u8;32],started:super::super::super::BootstrapBudget,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        guard()?;lease()?;started.check()?;public.check()?;installation.check()?;
        if public.private||!installation.private||sources.contains(&[0;32])||current_runtime==[0;32]{return Err(refused());}
        let name=kind.name(uid);if public.has_entry(&kind.stage(uid))?{return Err(refused());}
        let root=sub(public,&name,false)?;let journal=if kind==Kind::Service{installation.reopen()?}else{sub(installation,&name,true)?};
        for n in NEXT.into_iter().chain(ORIGINAL){if journal.has_entry(n)?{return Err(refused());}}
        for n in [NEXT_PUBLIC,ORIGINAL_PUBLIC]{if root.has_entry(n)?{return Err(refused());}}
        let names=kind.records();let mut records=Vec::with_capacity(4);for n in names{records.push(private(&journal,n)?);}let old:[Record;4]=records.try_into().map_err(|_|refused())?;
        let previous=crate::proxy::runtime::bound_client_bytes(old_runtime,retained).map_err(|_|refused())?;
        let expected=serde_json::to_vec(&Intent{schema:1,edition:crate::extension_update::EDITION.into(),release:retained.version_for(old_runtime)?.into(),source:sources[0],runtime:previous.digest(),uid,gid,identity})?;
        if old[0].bytes()!=expected||old[1].bytes()!=old[2].bytes()||old[1].bytes()!=old[3].bytes(){return Err(refused());}
        let prepared:Prepared=serde_json::from_slice(old[1].bytes())?;
        if prepared.schema!=2||prepared.intent!=super::super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[old[0].bytes()])
            ||!prepared.stage.is_valid()||prepared.receipt.nodes.contains(&prepared.stage)||serde_json::to_vec(&prepared)?!=old[1].bytes(){return Err(refused());}
        let old_bytes=serde_json::to_vec(&prepared.receipt)?;
        let value=Receipt::parse_retained(&old_bytes,old_runtime,retained,uid,gid,kind,identity)?;let old_public=receipt(&root,&old_bytes)?;
        let check=||{guard()?;started.check()?;root.check()?;journal.check()?;for r in &old{r.check_bytes(&journal)?;}old_public.check_bytes(&root)?;
            let tree=Tree::scan(root.reopen()?,&value,false,kind)?;tree.close()?;lease()};
        check()?;
        let current=Receipt{schema:2,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),runtime:current_runtime,uid,gid,nodes:value.nodes.clone(),identity};
        let bytes=serde_json::to_vec(&current)?;Receipt::parse_for(&bytes,current_runtime,uid,gid,kind,identity)?;
        let intent=serde_json::to_vec(&Intent{schema:1,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),source:sources[1],runtime:current_runtime,uid,gid,identity})?;
        let prepared=serde_json::to_vec(&Prepared{schema:2,intent:super::super::super::super::digest(b"milvago.macos.service-layout-intent.v1",&[&intent]),stage:prepared.stage,receipt:current})?;
        let mut next=Vec::with_capacity(4);
        for(i,n)in NEXT.into_iter().enumerate(){check()?;let r=journal.create_leased(n,if i==0{&intent}else{&prepared},0o600,lease)?;r.durable(&journal)?;next.push(r);check()?;}
        let next_public=root.create_leased(NEXT_PUBLIC,&bytes,0o644,lease)?;next_public.durable(&root)?;check()?;
        let next:[Record;4]=next.try_into().map_err(|_|refused())?;
        let result=Self{root,journal,kind,uid,value,old,next,old_public,next_public,started,state:State::Prepared};result.check()?;lease()?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.started.check()?;self.root.check()?;self.journal.check()?;
        for r in self.old.iter().chain(&self.next){r.check_bytes(&self.journal)?;}
        self.old_public.check_bytes(&self.root)?;self.next_public.check_bytes(&self.root)?;self.scan()?;self.started.check()
    }
    fn guarded(&self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{self.check()?;guard()?;self.check()?;lease()}
    fn move_record(&mut self,private:bool,next:bool,index:usize,to:&'static str,lease:&impl Fn()->Result<()>)->Result<()>{
        let names=self.kind.records();let parent=if private{&self.journal}else{&self.root};
        let r=if private{if next{self.next.get_mut(index)}else{self.old.get_mut(index)}.ok_or_else(refused)?}else{if next{&mut self.next_public}else{&mut self.old_public}};
        let allowed=if private{(0..4).any(|i|[(names[i],ORIGINAL[i]),(ORIGINAL[i],names[i]),(NEXT[i],names[i]),(names[i],NEXT[i])].contains(&(r.name,to)))}
            else{matches!((r.name,to),("layout.json",ORIGINAL_PUBLIC)|(ORIGINAL_PUBLIC,"layout.json")|(NEXT_PUBLIC,"layout.json")|("layout.json",NEXT_PUBLIC))};
        if !allowed{return Err(refused());}r.check_bytes(parent)?;let m=protected_unix::acl_metadata(&r.file)?;
        if m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=if private{0o600}else{0o644}||m.nlink()!=1||parent.has_entry(to)?{return Err(refused());}
        let from=c(r.name)?;let target=c(to)?;lease()?;
        #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
        if moved!=0{return Err(std::io::Error::last_os_error().into());}r.name=to;r.metadata=protected_unix::acl_metadata(&r.file)?;r.check_bytes(parent)?;r.durable(parent)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn apply(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared{return Err(refused());}self.state=State::Failed;self.guarded(guard,lease)?;
        for(i,n)in ORIGINAL.into_iter().enumerate(){self.move_record(true,false,i,n,lease)?;self.guarded(guard,lease)?;}
        self.move_record(false,false,0,ORIGINAL_PUBLIC,lease)?;self.guarded(guard,lease)?;
        self.move_record(false,true,0,layout::RECEIPT,lease)?;self.guarded(guard,lease)?;
        for(i,n)in self.kind.records().into_iter().enumerate(){self.move_record(true,true,i,n,lease)?;self.guarded(guard,lease)?;}
        self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<()>{
        if self.state==State::Restored{return self.guarded(guard,lease);}self.state=State::Failed;self.guarded(guard,lease)?;let names=self.kind.records();
        for(i,n)in NEXT.into_iter().enumerate(){if self.next[i].name==names[i]{self.move_record(true,true,i,n,lease)?;self.guarded(guard,lease)?;}}
        if self.next_public.name==layout::RECEIPT{self.move_record(false,true,0,NEXT_PUBLIC,lease)?;self.guarded(guard,lease)?;}
        if self.old_public.name==ORIGINAL_PUBLIC{self.move_record(false,false,0,layout::RECEIPT,lease)?;self.guarded(guard,lease)?;}
        for(i,n)in names.into_iter().enumerate(){if self.old[i].name==ORIGINAL[i]{self.move_record(true,false,i,n,lease)?;self.guarded(guard,lease)?;}}
        self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let checked=self.check();let mut closed=Ok(());for r in self.old.into_iter().chain(self.next){closed=closed.and(r.close());}
        checked.and(closed).and(self.old_public.close()).and(self.next_public.close()).and(self.root.close()).and(self.journal.close()).and(self.started.check())
    }
}
