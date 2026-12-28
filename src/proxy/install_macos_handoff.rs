//! Fresh Store publication. Directory ownership is the irreversible delegation.
use super::*;
use serde::{Serialize,Deserialize};
use std::ffi::{CString,CStr};
const STAGE:&str=".state.pending";
const LEAVES:[(&str,usize);3]=[("state.key",32),("state.bin",crate::STATE_LIMIT),("state.lock",1)];
type Node=crate::macos_file_identity::PersistentIdentity;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Intent{schema:u32,source:[u8;32],uid:u32,gid:u32,key_hash:String,data_hash:String,data_size:u64}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Prepared{schema:u32,intent_hash:String,directory:Node,key:Node,data:Node,lock:Node}
#[derive(Clone,Copy)]
struct View{node:Node,mode:u32,uid:u32,gid:u32,links:u64,size:u64}
fn node(file:&File)->Result<Node>{Ok(Node::of_file(file)?)}
fn view(parent:&File,name:&str)->Result<Option<View>>{
    let name=CString::new(name)?;let mut value=std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe{libc::fstatat(parent.as_raw_fd(),name.as_ptr(),value.as_mut_ptr(),libc::AT_SYMLINK_NOFOLLOW)}!=0{
        let error=std::io::Error::last_os_error();return if error.kind()==std::io::ErrorKind::NotFound{Ok(None)}else{Err(error.into())};
    }
    let value=unsafe{value.assume_init()};
    Ok(Some(View{node:Node::on_same_volume(parent,value.st_dev as u64,value.st_ino as u64)?,mode:value.st_mode as u32,
        uid:value.st_uid,gid:value.st_gid,links:value.st_nlink as u64,size:value.st_size.try_into()?}))
}
fn private_record(root:&RootDirectory,name:&'static str)->Result<Option<Record>>{
    let value=root.optional(name)?;
    if let Some(value)=&value{if value.metadata.mode()&0o7777!=0o600{return Err(refused());}}
    Ok(value)
}
fn parsed<T:serde::de::DeserializeOwned+Serialize>(record:&Record)->Result<T>{
    let value:T=serde_json::from_slice(record.bytes())?;
    if serde_json::to_vec(&value)?.as_slice()!=record.bytes(){return Err(refused());}Ok(value)
}
fn directory(value:View,expected:Node,uid:u32,gid:u32)->Result<()>{
    if value.node!=expected||value.mode&libc::S_IFMT as u32!=libc::S_IFDIR as u32||value.mode&0o7777!=0o700
        ||value.uid!=uid||value.gid!=gid||value.links==0{return Err(refused());}Ok(())
}
fn names(directory:&File)->Result<()>{
    let raw=unsafe{libc::fcntl(directory.as_raw_fd(),libc::F_DUPFD_CLOEXEC,0)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let stream=unsafe{libc::fdopendir(raw)};
    if stream.is_null(){let error=std::io::Error::last_os_error();unsafe{libc::close(raw)};return Err(error.into());}
    unsafe{libc::rewinddir(stream)};
    let result=(||->Result<()>{
        let mut seen=std::collections::BTreeSet::new();
        loop{
            // errno distinguishes EOF from a failed directory enumeration.
            #[cfg(target_os="macos")]
            unsafe{*libc::__error()=0;}
            #[cfg(target_os="linux")]
            unsafe{*libc::__errno_location()=0;}
            let entry=unsafe{libc::readdir(stream)};
            if entry.is_null(){if std::io::Error::last_os_error().raw_os_error()!=Some(0){return Err(std::io::Error::last_os_error().into());}break;}
            let name=unsafe{CStr::from_ptr((*entry).d_name.as_ptr())}.to_bytes();
            if matches!(name,b"."|b".."){continue;}
            if seen.len()>=3||!LEAVES.iter().any(|(expected,_)|expected.as_bytes()==name)||!seen.insert(name.to_vec()){return Err(refused());}
        }
        if seen.len()!=3{return Err(refused());}Ok(())
    })();
    let closed=unsafe{libc::closedir(stream)};
    result?;if closed!=0{return Err(std::io::Error::last_os_error().into());}Ok(())
}
fn stage(public:&RootDirectory)->Result<RootDirectory>{
    let path=public.path.join(STAGE);
    #[cfg(all(test,target_os="linux"))]
    {return public.fixture_child(&path,true);}
    #[cfg(all(test,not(target_os="linux")))]
    if public.fixture{return RootDirectory::fixture(&path,true);}
    #[cfg(target_os="macos")]
    return RootDirectory::open(&path,true);
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    Err(refused())
}
fn leaf(stage:&RootDirectory,name:&'static str,bytes:&[u8],lease:&impl Fn()->Result<()>)->Result<()>{
    let name_c=CString::new(name)?;stage.check()?;
    lease()?;
    let raw=unsafe{libc::openat(stage.file.as_raw_fd(),name_c.as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if raw<0{return Err(std::io::Error::last_os_error().into());}
    let mut file=unsafe{File::from_raw_fd(raw)};let before=file.metadata()?;
    if !before.is_file()||before.uid()!=0||before.gid()!=0||before.nlink()!=1||before.mode()&0o7777!=0o600{return Err(refused());}
    lease()?;file.write_all(bytes)?;sync(&file)?;sync(&stage.file)?;stage.check()?;close(file)?;lease()
}
fn expected_nodes(value:&Prepared)->[Node;3]{[value.key,value.data,value.lock]}
fn delegated_leaves(file:&File,prepared:&Prepared,uid:u32,gid:u32,data_size:u64)->Result<()>{
    directory(view(file,".")?.ok_or_else(refused)?,prepared.directory,0,0)?;names(file)?;
    for(index,(name,_))in LEAVES.iter().enumerate(){
        let v=view(file,name)?.ok_or_else(refused)?;
        let size=match index{0=>32,1=>data_size,_=>0};
        if v.node!=expected_nodes(prepared)[index]||v.uid!=uid||v.gid!=gid||v.mode&0o7777!=0o600
            ||v.mode&libc::S_IFMT as u32!=libc::S_IFREG as u32||v.links!=1||v.size!=size{return Err(refused());}
    }Ok(())
}
fn published_directory(public:&RootDirectory,expected:Node,uid:u32,gid:u32)->Result<()>{
    public.check()?;directory(view(&public.file,"state")?.ok_or_else(refused)?,expected,uid,gid)?;
    if view(&public.file,STAGE)?.is_some(){return Err(refused());}Ok(())
}
fn records(stage:&RootDirectory,intent:&Intent,prepared:Option<&Prepared>,lease:&impl Fn()->Result<()>)->Result<Vec<Record>>{
    stage.check()?;names(&stage.file)?;
    // Before directory delegation, service UID has never had access to this
    // root-0700 staging tree. Recover partial leaf ownership by fixed names only.
    for (index,(name,_)) in LEAVES.iter().enumerate(){
        let value=view(&stage.file,name)?.ok_or_else(refused)?;
        let expected_size=match index{0=>32,1=>intent.data_size,_=>0};
        if value.mode&libc::S_IFMT as u32!=libc::S_IFREG as u32||value.mode&0o7777!=0o600||value.links!=1||value.size!=expected_size
            ||!((value.uid,value.gid)==(0,0)||prepared.is_some()&&(value.uid,value.gid)==(intent.uid,intent.gid))
            ||prepared.is_some_and(|p|value.node!=expected_nodes(p)[index]){return Err(refused());}
        if value.uid!=0{
            let name=CString::new(*name)?;
            lease()?;
            if unsafe{libc::fchownat(stage.file.as_raw_fd(),name.as_ptr(),0,0,libc::AT_SYMLINK_NOFOLLOW)}!=0{return Err(std::io::Error::last_os_error().into());}
            let after=view(&stage.file,LEAVES[index].0)?.ok_or_else(refused)?;
            if after.node!=value.node||after.uid!=0||after.gid!=0||after.mode!=value.mode||after.links!=1||after.size!=expected_size{return Err(refused());}
        }
    }
    let result=LEAVES.iter().map(|(name,limit)|stage.record(name,*limit,true)).collect::<Result<Vec<_>>>()?;
    if crate::sha256_hex(result[0].bytes())!=intent.key_hash||crate::sha256_hex(result[1].bytes())!=intent.data_hash||!result[2].bytes().is_empty(){return Err(refused());}
    for record in &result{record.durable(stage)?;}Ok(result)
}
fn transfer(stage:RootDirectory,records:Vec<Record>,prepared:&Prepared,uid:u32,gid:u32,guard:&mut impl FnMut()->Result<()>,lease:&impl Fn()->Result<()>)->Result<File>{
    directory(view(&stage.file,".")?.ok_or_else(refused)?,prepared.directory,0,0)?;
    let lock=stage.state_lock()?;
    for (index,record) in records.into_iter().enumerate(){
        guard()?;record.check(&stage)?;
        if node(&record.file)?!=expected_nodes(prepared)[index]{return Err(refused());}
        lease()?;
        if unsafe{libc::fchown(record.file.as_raw_fd(),uid,gid)}!=0{return Err(std::io::Error::last_os_error().into());}
        let after=record.file.metadata()?;
        if node(&record.file)?!=expected_nodes(prepared)[index]||after.uid()!=uid||after.gid()!=gid||after.nlink()!=1||after.mode()&0o7777!=0o600{return Err(refused());}
        sync(&record.file)?;sync(&stage.file)?;record.close()?;
        #[cfg(test)]
        fault([Fault::HandoffKey,Fault::HandoffData,Fault::HandoffLock][index])?;
    }
    close(lock)?;guard()?;stage.check()?;
    let RootDirectory{directory:extra,file,..}=stage;extra.close()?;Ok(file)
}
fn delegate(file:File,prepared:&Prepared,uid:u32,gid:u32,lease:&impl Fn()->Result<()>)->Result<()>{
    lease()?;
    if unsafe{libc::fchown(file.as_raw_fd(),uid,gid)}!=0{return Err(std::io::Error::last_os_error().into());}
    let metadata=file.metadata()?;
    if node(&file)?!=prepared.directory||metadata.uid()!=uid||metadata.gid()!=gid||metadata.mode()&0o7777!=0o700{return Err(refused());}
    sync(&file)?;close(file)?;
    #[cfg(test)]
    fault(Fault::HandoffDirectory)?;
    lease()
}
#[cfg(test)]
pub(super) fn delegate_fixture(path:&Path,uid:u32,gid:u32,lease:impl Fn()->Result<()>)->Result<()>{
    let file=File::open(path)?;let directory=node(&file)?;
    let prepared=Prepared{schema:2,intent_hash:String::new(),directory,key:directory,data:directory,lock:directory};
    delegate(file,&prepared,uid,gid,&lease)
}
// Retain only Root journals and the delegated directory identity. In particular,
// checking this witness never opens service-owned state or key contents.
pub(in crate::proxy::policy::installation) struct Published{intent:Record,prepared:Record,delegating:Record,complete:Record,directory:Node,uid:u32,gid:u32}
impl Published{
    pub(in crate::proxy::policy::installation) fn witnesses(&self) -> [[u8; 32]; 4] {
        [&self.intent, &self.prepared, &self.delegating, &self.complete].map(Record::witness)
    }
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory)->Result<()>{
        for record in [&self.intent,&self.prepared,&self.delegating,&self.complete]{record.check_bytes(installation)?;}
        published_directory(public,self.directory,self.uid,self.gid)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{let a=self.intent.close();let b=self.prepared.close();let c=self.delegating.close();let d=self.complete.close();a.and(b).and(c).and(d)}
}
pub(in crate::proxy::policy::installation) fn reopen_published(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],uid:u32,gid:u32)->Result<Published>{
    let intent=installation.record_exact(INTENT,LIMIT,0o600)?;
    let prepared=installation.record_exact(PREPARED,LIMIT,0o600)?;
    let delegating=installation.record_exact(DELEGATING,LIMIT,0o600)?;
    let complete=installation.record_exact(COMPLETE,LIMIT,0o600)?;
    let requirements:Intent=parsed(&intent)?;
    let receipt:Prepared=parsed(&prepared)?;
    if requirements.schema!=1||requirements.source!=source||requirements.uid!=uid||requirements.gid!=gid
        ||receipt.schema!=2||receipt.intent_hash!=crate::sha256_hex(intent.bytes())
        ||delegating.bytes()!=prepared.bytes()||complete.bytes()!=prepared.bytes(){return Err(refused());}
    let value=Published{intent,prepared,delegating,complete,directory:receipt.directory,uid,gid};
    value.check(public,installation)?;Ok(value)
}
pub(super) fn publish(public:&RootDirectory,installation:&RootDirectory,source:[u8;32],uid:u32,gid:u32,fresh:bool,
    prepare:impl FnOnce()->Result<(Zeroizing<Vec<u8>>,Zeroizing<Vec<u8>>)>,mut guard:impl FnMut()->Result<()>,lease:impl Fn()->Result<()>)->Result<Published>{
    if !installation.private||public.private||matches!(uid,0|u32::MAX)||matches!(gid,0|u32::MAX){return Err(refused());}
    guard()?;
    let mut intent_record=private_record(installation,INTENT)?;
    let mut prepared_record=private_record(installation,PREPARED)?;
    let mut delegating=private_record(installation,DELEGATING)?;
    let complete=private_record(installation,COMPLETE)?;
    let current=view(&public.file,"state")?;let pending=view(&public.file,STAGE)?;
    if fresh&&(intent_record.is_some()||prepared_record.is_some()||delegating.is_some()||complete.is_some()||current.is_some()||pending.is_some()){return Err(refused());}
    if intent_record.is_none(){
        if prepared_record.is_some()||delegating.is_some()||complete.is_some()||current.is_some()||pending.is_some(){return Err(refused());}
        let(key,data)=prepare()?;guard()?;
        if key.len()!=32||data.len()<29||data.len()>crate::STATE_LIMIT||data[0]!=1{return Err(refused());}
        let intent=Intent{schema:1,source,uid,gid,key_hash:crate::sha256_hex(&key),data_hash:crate::sha256_hex(&data),data_size:data.len() as u64};
        intent_record=Some(installation.create_leased(INTENT,&serde_json::to_vec(&intent)?,0o600,&lease)?);
        #[cfg(test)]
        fault(Fault::HandoffIntent)?;
        guard()?;intent_record.as_ref().ok_or_else(refused)?.check_bytes(installation)?;lease()?;
        if unsafe{libc::mkdirat(public.file.as_raw_fd(),c".state.pending".as_ptr(),0o700)}!=0{return Err(std::io::Error::last_os_error().into());}
        sync(&public.file)?;let stage=stage(public)?;
        leaf(&stage,"state.key",&key,&lease)?;leaf(&stage,"state.bin",&data,&lease)?;leaf(&stage,"state.lock",b"",&lease)?;stage.close()?;lease()?;
        #[cfg(test)]
        fault(Fault::HandoffStaged)?;
    }
    let intent_record=intent_record.ok_or_else(refused)?;intent_record.durable(installation)?;
    let intent:Intent=parsed(&intent_record)?;
    if intent.schema!=1||intent.source!=source||intent.uid!=uid||intent.gid!=gid||intent.data_size<29||intent.data_size>crate::STATE_LIMIT as u64{return Err(refused());}
    if prepared_record.is_none(){
        if delegating.is_some()||complete.is_some()||view(&public.file,"state")?.is_some(){return Err(refused());}
        let stage=stage(public)?;let records=records(&stage,&intent,None,&lease)?;let lock=stage.state_lock()?;
        let prepared=Prepared{schema:2,intent_hash:crate::sha256_hex(intent_record.bytes()),directory:node(&stage.file)?,
            key:node(&records[0].file)?,data:node(&records[1].file)?,lock:node(&records[2].file)?};
        guard()?;intent_record.check_bytes(installation)?;stage.check_lock("state.lock",&lock)?;names(&stage.file)?;
        for record in &records{record.check_bytes(&stage)?;}
        prepared_record=Some(installation.create_leased(PREPARED,&serde_json::to_vec(&prepared)?,0o600,&lease)?);
        let mut closed=Ok(());for record in records{closed=closed.and(record.close());}let a=close(lock);let b=stage.close();closed.and(a).and(b)?;lease()?;
        #[cfg(test)]
        fault(Fault::HandoffPrepared)?;
    }
    let prepared_record=prepared_record.ok_or_else(refused)?;prepared_record.durable(installation)?;
    let prepared:Prepared=parsed(&prepared_record)?;
    if prepared.schema!=2||prepared.intent_hash!=crate::sha256_hex(intent_record.bytes()){return Err(refused());}
    if let Some(record)=&delegating{if record.bytes()!=prepared_record.bytes(){return Err(refused());}record.durable(installation)?;}
    let mut check=||->Result<()>{guard()?;intent_record.check_bytes(installation)?;prepared_record.check_bytes(installation)?;lease()};
    check()?;
    if let Some(current)=view(&public.file,"state")?{
        if delegating.is_none(){return Err(refused());}
        directory(current,prepared.directory,uid,gid)?;
        if view(&public.file,STAGE)?.is_some(){return Err(refused());}
    }else{
        if complete.is_some(){return Err(refused());}
        let pending=view(&public.file,STAGE)?.ok_or_else(refused)?;
        if (pending.uid,pending.gid)==(0,0){
            directory(pending,prepared.directory,0,0)?;
            let stage=stage(public)?;
            let file=if delegating.is_none(){
                let records=records(&stage,&intent,Some(&prepared),&lease)?;
                transfer(stage,records,&prepared,uid,gid,&mut check,&lease)?
            }else{
                // Delegation may already have been attempted. Only inspect
                // fixed entry metadata; never reclaim or parse their contents.
                let RootDirectory{directory:extra,file,..}=stage;extra.close()?;file
            };
            check()?;
            if delegating.is_none(){delegating=Some(installation.create_leased(DELEGATING,prepared_record.bytes(),0o600,&lease)?);}
            #[cfg(test)]
            fault(Fault::HandoffDelegating)?;
            check()?;delegating.as_ref().ok_or_else(refused)?.check_bytes(installation)?;
            // Closed leaf writers must still name the PREPARED inodes after
            // the last callback, while the parent is still Root-owned.
            delegated_leaves(&file,&prepared,uid,gid,intent.data_size)?;
            public.check()?;directory(view(&public.file,STAGE)?.ok_or_else(refused)?,prepared.directory,0,0)?;
            if view(&public.file,"state")?.is_some(){return Err(refused());}
            delegate(file,&prepared,uid,gid,&lease)?;
        }else{
            if delegating.is_none(){return Err(refused());}
            directory(pending,prepared.directory,uid,gid)?;
        }
        // After directory delegation, no root open/read/parsing of this tree.
        check()?;directory(view(&public.file,STAGE)?.ok_or_else(refused)?,prepared.directory,uid,gid)?;
        delegating.as_ref().ok_or_else(refused)?.check_bytes(installation)?;
        #[cfg(test)]
        fault(Fault::HandoffBeforeRename)?;
        lease()?;
        #[cfg(target_os="macos")]
        let result=unsafe{libc::renameatx_np(public.file.as_raw_fd(),c".state.pending".as_ptr(),public.file.as_raw_fd(),c"state".as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]
        let result=unsafe{libc::renameat2(public.file.as_raw_fd(),c".state.pending".as_ptr(),public.file.as_raw_fd(),c"state".as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
        let result=-1;
        if result!=0{return Err(std::io::Error::last_os_error().into());}
        #[cfg(test)]
        fault(Fault::HandoffAfterRename)?;
        sync(&public.file)?;check()?;
        directory(view(&public.file,"state")?.ok_or_else(refused)?,prepared.directory,uid,gid)?;
    }
    sync(&public.file)?;check()?;
    published_directory(public,prepared.directory,uid,gid)?;
    delegating.as_ref().ok_or_else(refused)?.check_bytes(installation)?;
    let complete=match complete{
        Some(record)=>{if record.bytes()!=prepared_record.bytes(){return Err(refused());}record.durable(installation)?;record},
        None=>installation.create_leased(COMPLETE,prepared_record.bytes(),0o600,&lease)?,
    };
    #[cfg(test)]
    fault(Fault::HandoffComplete)?;
    check()?;
    let published=Published{intent:intent_record,prepared:prepared_record,delegating:delegating.ok_or_else(refused)?,complete,directory:prepared.directory,uid,gid};
    published.check(public,installation)?;lease()?;Ok(published)
}
