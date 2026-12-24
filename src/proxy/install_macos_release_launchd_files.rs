//! Replace the complete fixed discovery publication under a retained mutation.
//! File receipts are data: this never loads a job or removes a retirement fence.
use super::*;
use super::super::super::{Identity,BootstrapBudget,preparation,preflight::release::bound::Observation};
#[path="install_macos_release_parent_launchd_files.rs"]
mod parent_read;
pub(in crate::proxy::policy::installation) use parent_read::ParentPublication;
#[path="install_macos_release_recovery_launchd_files.rs"]
mod recovery;
pub(in crate::proxy::policy::installation) use recovery::Recovered;

// Indices fix both the destination directory and the allowed rename pairs.
// Global backup names deliberately have no .plist suffix.
const PRIVATE_CURRENT:[&str;3]=[INTENT,PREPARED,READY];
const PRIVATE_NEXT:[&str;3]=[".release-launchd-intent.next",".release-launchd-prepared.next",".release-launchd-ready.next"];
const PRIVATE_OLD:[&str;3]=[".release-launchd-intent.original",".release-launchd-prepared.original",".release-launchd-ready.original"];
pub(in crate::proxy::policy::installation::files) fn global_names()->[(&'static str,&'static str);2]{
    if crate::extension_update::EDITION=="community"{[
        (".ai.milvago.community.agent.release-next",".ai.milvago.community.agent.release-original"),
        (".ai.milvago.community.tls-maintenance.release-next",".ai.milvago.community.tls-maintenance.release-original"),
    ]}else{[
        (".ai.milvago.commercial.agent.release-next",".ai.milvago.commercial.agent.release-original"),
        (".ai.milvago.commercial.tls-maintenance.release-next",".ai.milvago.commercial.tls-maintenance.release-original"),
    ]}
}
fn names(index:usize)->Result<(&'static str,&'static str,&'static str)>{
    match index{
        0|3|5=>{let n=match index{0=>0,3=>1,_=>2};Ok((PRIVATE_CURRENT[n],PRIVATE_NEXT[n],PRIVATE_OLD[n]))},
        1|2=>{let n=index-1;Ok((service_launchd::names()[n].1,global_names()[n].0,global_names()[n].1))},
        4=>Ok((service_launchd::RECEIPT,".release-launchd-receipt.next",".release-launchd-receipt.original")),
        _=>Err(refused()),
    }
}
fn mode(index:usize)->u32{if matches!(index,0|3|5){0o600}else{0o644}}
fn projected_record(record:&Record,index:usize)->Result<[u8;32]>{
    if !matches!(index,0|3){return Err(refused());}
    let(current,next,_)=names(index)?;
    if !record.private||![current,next].contains(&record.name){return Err(refused());}
    Ok(crate::proxy::policy::digest(b"milvago.macos.preparation-record.v2",&[current.as_bytes(),&record.persistent.volume,&record.persistent.inode.to_be_bytes(),record.bytes()]))
}
fn intent_data(public:&RootDirectory,source:[u8;32],operation:uuid::Uuid,preparation:[u8;32],directory:Node,bundle:&Bundle)->Result<Intent>{
    if preparation==[0;32]||operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
    Ok(Intent{schema:4,operation,source,prepared:crate::proxy::service_jobs::verify_bundle(public.directory(),bundle)?,directory,preparation:Some(preparation)})
}
fn expected_data<'a>(public:&RootDirectory,source:[u8;32],operation:uuid::Uuid,preparation:[u8;32],directory:Node,bundle:&Bundle,get:&impl Fn(usize)->Result<&'a Record>)->Result<Vec<(usize,Vec<u8>)>>{
    let parsed=intent_data(public,source,operation,preparation,directory,bundle)?;
    let prepared=Prepared{schema:2,intent:projected_record(get(0)?,0)?,jobs:[FileWitness::of(get(1)?),FileWitness::of(get(2)?)]};
    let receipt=Receipt{schema:2,intent_sha256:crate::sha256_hex(get(0)?.bytes()),prepared:parsed.prepared.clone(),directory,jobs:[get(1)?.persistent,get(2)?.persistent]};
    let ready=Ready{schema:2,pair:projected_record(get(3)?,3)?,receipt:FileWitness::of(get(4)?)};
    let mut values=vec![(0,serde_json::to_vec(&parsed)?),(3,serde_json::to_vec(&prepared)?),(4,serde_json::to_vec(&receipt)?),(5,serde_json::to_vec(&ready)?)];
    for(index,(_,bytes))in bundle.files().enumerate(){values.push((index+1,bytes.to_vec()));}Ok(values)
}
#[derive(Clone,Copy,PartialEq,Eq)]enum State{Original,Preparing,Prepared,Applied,Restored,Failed}
pub(in crate::proxy::policy::installation) struct Replacement{
    global:RootDirectory,directory:Node,old:Vec<(usize,Record)>,next:Vec<(usize,Record)>,
    state:State,operation:Option<uuid::Uuid>,started:BootstrapBudget,
}
impl Replacement{
    pub(in crate::proxy::policy::installation) fn capture(identity:&Identity,global:RootDirectory,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;identity.check()?;lease()?;
        let directory=check(&global)?;
        let bundle=identity.runtime_binding.service_jobs_data()?;
        let preparation=preparation::RetirementEvidence::capture(identity)?;
        let witness=preparation.as_ref().map_or([0;32],preparation::RetirementEvidence::witness);
        let publication=super::reopen(&identity.public,&identity.installation,&global,
            super::super::super::service_launchd::stamp(identity),witness,&bundle)?;
        publication.check_at(&identity.public,&identity.installation,&global,&bundle)?;
        if let Some(p)=&preparation{p.check(identity)?;}
        let parsed:Intent=read_canonical(&publication.intent)?;
        if parsed.operation==uuid::Uuid::max(){return Err(refused());}
        let Published{value:original,intent,receipt,retained}=publication;
        let mut old=vec![(0,intent),(4,receipt)];
        if let Some((Pair{journal,jobs:[agent,maintenance]},ready))=retained{
            old.extend([(1,agent),(2,maintenance),(3,journal),(5,ready)]);
        }else{
            for(index,(_,name))in service_launchd::names().into_iter().enumerate(){
                old.push((index+1,global.record_exact(name,crate::proxy::service_jobs::LIMIT,0o644)?));
            }
        }
        for(index,record)in &old{if matches!(*index,1|2)&&record.persistent!=original.jobs[*index-1]{return Err(refused());}}
        if service_launchd::verify_at(identity.public.directory(),global.directory(),&bundle)?!=original{return Err(refused());}
        if let Some(p)=preparation{p.close()?;}
        let value=Self{global,directory,old,next:Vec::new(),state:State::Original,operation:None,started:identity.operation()};
        value.check(&identity.public,&identity.installation)?;guard()?;value.check(&identity.public,&identity.installation)?;lease()?;Ok(value)
    }
    fn parent<'a>(&'a self,public:&'a RootDirectory,installation:&'a RootDirectory,index:usize)->Result<&'a RootDirectory>{
        match index{0|3|5=>Ok(installation),1|2=>Ok(&self.global),4=>Ok(public),_=>Err(refused())}
    }
    pub(in crate::proxy::policy::installation) fn applied(&self)->bool{self.state==State::Applied}
    pub(in crate::proxy::policy::installation) fn original_witnesses(&self,public:&RootDirectory,installation:&RootDirectory)->Result<[[u8;32];2]>{
        if self.state!=State::Original{return Err(refused());}self.check(public,installation)?;
        let witness=|index|->Result<[u8;32]>{
            let record=self.old.iter().find(|(i,_)|*i==index).map(|(_,r)|r).ok_or_else(refused)?;
            if record.name!=names(index)?.0{return Err(refused());}Ok(record.witness())
        };
        Ok([witness(0)?,witness(4)?])
    }
    pub(in crate::proxy::policy::installation) fn original_directory(&self,public:&RootDirectory,installation:&RootDirectory)->Result<RootDirectory>{
        self.original_witnesses(public,installation)?;self.global.reopen()
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        self.started.check()?;public.check()?;installation.check()?;
        if public.private||!installation.private||check(&self.global)?!=self.directory||self.next.len()>6{return Err(refused());}
        for(index,record)in self.old.iter().chain(&self.next){
            let(current,next,old)=names(*index)?;
            if ![current,next,old].contains(&record.name)||record.metadata.mode()&0o7777!=mode(*index)
                ||record.metadata.uid()!=0||record.metadata.gid()!=0||record.metadata.nlink()!=1{return Err(refused());}
            record.check_bytes(self.parent(public,installation,*index)?)?;
        }
        for index in 0..6{
            let(current,next,old)=names(index)?;let parent=self.parent(public,installation,index)?;
            let owned=|name|self.old.iter().chain(&self.next).any(|(i,r)|*i==index&&r.name==name);
            for name in [current,old]{if !owned(name)&&parent.has_entry(name)?{return Err(refused());}}
            // Failed exclusive creation may leave an inert unowned next file.
            // It is preserved, never adopted by rollback or a repeated prepare.
            if self.state==State::Original&&!owned(next)&&parent.has_entry(next)?{return Err(refused());}
        }
        absent(public,&[STAGE])?;for(stage,_)in service_launchd::names(){absent(&self.global,&[stage])?;}
        self.started.check()
    }
    fn guarded(&self,identity:&Identity,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        self.check(&identity.public,&identity.installation)?;guard()?;self.check(&identity.public,&identity.installation)?;lease()
    }
    fn next(&self,index:usize)->Result<&Record>{self.next.iter().find(|(i,_)|*i==index).map(|(_,r)|r).ok_or_else(refused)}
    fn projected(&self,index:usize)->Result<[u8;32]>{
        projected_record(self.next(index)?,index)
    }
    fn create(&mut self,identity:&Identity,index:usize,bytes:&[u8],guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        self.guarded(identity,guard,lease)?;
        if self.next.iter().any(|(i,_)|*i==index){return Err(refused());}
        let parent=self.parent(&identity.public,&identity.installation,index)?;
        let record=parent.create_leased(names(index)?.1,bytes,mode(index),&||lease())?;
        self.next.push((index,record));
        self.next(index)?.durable(self.parent(&identity.public,&identity.installation,index)?)?;
        self.guarded(identity,guard,lease)
    }
    fn bundle(identity:&Identity)->Result<Bundle>{
        identity.runtime_binding.service_jobs_data()
    }
    fn intent(&self,identity:&Identity,preparation:[u8;32],bundle:&Bundle)->Result<Intent>{
        intent_data(&identity.public,super::super::super::service_launchd::stamp(identity),self.operation.ok_or_else(refused)?,preparation,self.directory,bundle)
    }
    fn receipt(&self,parsed:&Intent)->Result<Receipt>{
        Ok(Receipt{schema:2,intent_sha256:crate::sha256_hex(self.next(0)?.bytes()),prepared:parsed.prepared.clone(),
            directory:self.directory,jobs:[self.next(1)?.persistent,self.next(2)?.persistent]})
    }
    fn verify(&self,identity:&Identity,preparation:[u8;32],bundle:&Bundle)->Result<()>{
        if self.next.len()!=6{return Err(refused());}self.check(&identity.public,&identity.installation)?;
        for(index,bytes)in expected_data(&identity.public,super::super::super::service_launchd::stamp(identity),self.operation.ok_or_else(refused)?,preparation,self.directory,bundle,&|n|self.next(n))?{
            if self.next(index)?.bytes()!=bytes{return Err(refused());}
        }
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn prepare(&mut self,identity:&Identity,observation:&Observation,preparation:&super::super::release_preparation::Replacement,operation:uuid::Uuid,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Original||operation.is_nil()||operation==uuid::Uuid::max(){return Err(refused());}
        self.state=State::Preparing;self.operation=Some(operation);
        let result:Result<()>=(||{
            self.guarded(identity,guard,lease)?;
            for index in 0..6{if self.parent(&identity.public,&identity.installation,index)?.has_entry(names(index)?.1)?{return Err(refused());}}
            let proof=preparation.witness(identity,observation,lease)?;let bundle=Self::bundle(identity)?;
            let parsed=self.intent(identity,proof,&bundle)?;
            self.create(identity,0,&serde_json::to_vec(&parsed)?,guard,lease)?;
            for(index,(_,bytes))in bundle.files().enumerate(){self.create(identity,index+1,bytes,guard,lease)?;}
            let prepared=Prepared{schema:2,intent:self.projected(0)?,jobs:[FileWitness::of(self.next(1)?),FileWitness::of(self.next(2)?)]};
            self.create(identity,3,&serde_json::to_vec(&prepared)?,guard,lease)?;
            self.create(identity,4,&serde_json::to_vec(&self.receipt(&parsed)?)?,guard,lease)?;
            let ready=Ready{schema:2,pair:self.projected(3)?,receipt:FileWitness::of(self.next(4)?)};
            self.create(identity,5,&serde_json::to_vec(&ready)?,guard,lease)?;
            self.verify(identity,preparation.witness(identity,observation,lease)?,&bundle)?;
            self.guarded(identity,guard,lease)
        })();self.state=if result.is_ok(){State::Prepared}else{State::Failed};result
    }
    fn move_record(&mut self,public:&RootDirectory,installation:&RootDirectory,new:bool,index:usize,to:&'static str,lease:&dyn Fn()->Result<()>)->Result<()>{
        let parent=match index{0|3|5=>installation,1|2=>&self.global,4=>public,_=>return Err(refused())};
        let list=if new{&mut self.next}else{&mut self.old};
        let record=list.iter_mut().find(|(i,_)|*i==index).map(|(_,r)|r).ok_or_else(refused)?;
        let(current,next,old)=names(index)?;
        let allowed=if new{[(next,current),(current,next)]}else{[(current,old),(old,current)]};
        if !allowed.contains(&(record.name,to))||parent.has_entry(to)?{return Err(refused());}
        record.check_bytes(parent)?;let before=crate::protected_unix::acl_metadata(&record.file)?;
        let from=std::ffi::CString::new(record.name)?;let target=std::ffi::CString::new(to)?;lease()?;
        #[cfg(target_os="macos")]let moved=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]let moved=unsafe{libc::renameat2(parent.file.as_raw_fd(),from.as_ptr(),parent.file.as_raw_fd(),target.as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let moved=-1;
        if moved!=0{return Err(std::io::Error::last_os_error().into());}
        record.name=to;let after=crate::protected_unix::acl_metadata(&record.file)?;record.metadata=after.clone();
        if(before.dev(),before.ino(),before.uid(),before.gid(),before.mode(),before.nlink(),before.len(),before.mtime(),before.mtime_nsec())
            !=(after.dev(),after.ino(),after.uid(),after.gid(),after.mode(),after.nlink(),after.len(),after.mtime(),after.mtime_nsec()){return Err(refused());}
        record.check_bytes(parent)?;record.durable(parent)?;lease()
    }
    pub(in crate::proxy::policy::installation) fn apply(&mut self,identity:&Identity,observation:&Observation,preparation:&super::super::release_preparation::Replacement,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state!=State::Prepared{return Err(refused());}self.state=State::Failed;
        let bundle=Self::bundle(identity)?;self.verify(identity,preparation.witness(identity,observation,lease)?,&bundle)?;self.guarded(identity,guard,lease)?;
        for index in [4,5,3,2,1,0]{if self.old.iter().any(|(i,_)|*i==index){self.move_record(&identity.public,&identity.installation,false,index,names(index)?.2,lease)?;self.guarded(identity,guard,lease)?;}}
        for index in [0,1,2,3,4,5]{self.move_record(&identity.public,&identity.installation,true,index,names(index)?.0,lease)?;self.guarded(identity,guard,lease)?;}
        let proof=preparation.witness(identity,observation,lease)?;self.verify(identity,proof,&bundle)?;
        super::reopen(&identity.public,&identity.installation,&self.global,super::super::super::service_launchd::stamp(identity),proof,&bundle)?.close()?;
        self.guarded(identity,guard,lease)?;self.state=State::Applied;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn witnesses(&self,identity:&Identity,observation:&Observation,preparation:&super::super::release_preparation::Replacement,lease:&dyn Fn()->Result<()>)->Result<[[u8;32];2]>{
        if !self.applied(){return Err(refused());}let proof=preparation.witness(identity,observation,lease)?;let bundle=Self::bundle(identity)?;
        self.verify(identity,proof,&bundle)?;
        super::reopen(&identity.public,&identity.installation,&self.global,super::super::super::service_launchd::stamp(identity),proof,&bundle)?.close()?;
        lease()?;self.check(&identity.public,&identity.installation)?;Ok([self.next(0)?.witness(),self.next(4)?.witness()])
    }
    pub(in crate::proxy::policy::installation) fn rollback(&mut self,identity:&Identity,guard:&dyn Fn()->Result<()>,lease:&dyn Fn()->Result<()>)->Result<()>{
        if self.state==State::Restored{return self.guarded(identity,guard,lease);}self.state=State::Failed;self.guarded(identity,guard,lease)?;
        for index in [5,4,3,2,1,0]{if self.next.iter().any(|(i,r)|*i==index&&r.name==names(index).expect("fixed slot").0){
            self.move_record(&identity.public,&identity.installation,true,index,names(index)?.1,lease)?;self.guarded(identity,guard,lease)?;
        }}
        for index in [0,1,2,3,5,4]{if self.old.iter().any(|(i,r)|*i==index&&r.name==names(index).expect("fixed slot").2){
            self.move_record(&identity.public,&identity.installation,false,index,names(index)?.0,lease)?;self.guarded(identity,guard,lease)?;
        }}self.state=State::Restored;Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        let checked=self.check(public,installation);let mut closed=Ok(());for(_,r)in self.old.into_iter().chain(self.next){closed=closed.and(r.close());}
        checked.and(closed).and(self.global.close()).and(self.started.check())
    }
}
