//! Fixed current/original publication observations after fresh recovery locks.
//! Historical bundles and startup acknowledgements remain data, never authority.
use super::*;
use super::super::super::super::runtime::RecoveryLayoutData;
use super::super::super::super::service_start;
const JOBS:&str=".release-service-jobs.original";
const JOB_INTENT:&str=".release-service-jobs-intent.original";
const JOB_FILES:[&str;3]=["agent.plist","tls-maintenance.plist","publication.json"];

pub(in crate::proxy::policy::installation) struct Recovered{
    global:RootDirectory,directory:Node,current:Vec<Record>,old:Vec<(usize,Record)>,starts:Vec<Record>,
    jobs:RootDirectory,job_records:Vec<Record>,job_intent:Record,
}
fn old_witness(r:&Record,index:usize)->Result<[u8;32]>{
    if !matches!(index,0|3|4)||r.name!=names(index)?.2||r.private!=(index!=4){return Err(refused());}
    Ok(crate::proxy::policy::digest(b"milvago.macos.preparation-record.v2",&[names(index)?.0.as_bytes(),&r.persistent.volume,&r.persistent.inode.to_be_bytes(),r.bytes()]))
}
fn old_source(i:&Identity,data:&RecoveryLayoutData,domain:&[u8])->[u8;32]{
    crate::proxy::policy::digest(domain,&[&data.pair.0,&data.runtimes[0],i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()])
}
impl Recovered{
    fn parent<'a>(&'a self,i:&'a Identity,index:usize)->Result<&'a RootDirectory>{match index{0|3|5=>Ok(&i.installation),1|2=>Ok(&self.global),4=>Ok(&i.public),_=>Err(refused())}}
    fn previous(&self,index:usize)->Result<&Record>{self.old.iter().find(|(n,_)|*n==index).map(|(_,r)|r).ok_or_else(refused)}
    pub(in crate::proxy::policy::installation) fn open(i:&Identity,global:RootDirectory,data:&RecoveryLayoutData,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<Self>{
        guard()?;i.check()?;let directory=check(&global)?;
        #[cfg(target_os="macos")]let jobs=RootDirectory::open(&i.public.path.join(JOBS),false)?;
        #[cfg(all(test,target_os="linux"))]let jobs=RootDirectory::strict_fixture(&i.public.path.join(JOBS),false)?;
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]return Err(refused());
        let job_intent=i.installation.record_exact(JOB_INTENT,4096,0o600)?;
        let mut value=Self{global,directory,current:Vec::new(),old:Vec::new(),starts:Vec::new(),jobs,job_records:Vec::new(),job_intent};
        let result=(||{
            for name in JOB_FILES{guard()?;value.job_records.push(value.jobs.record_exact(name,crate::proxy::service_jobs::LIMIT,0o644)?);}
            for n in 0..6{
                guard()?;let(current,_,old)=names(n)?;
                value.current.push(value.parent(i,n)?.record_exact(current,crate::proxy::service_jobs::LIMIT,mode(n))?);
                if value.parent(i,n)?.has_entry(old)?{value.old.push((n,value.parent(i,n)?.record_exact(old,crate::proxy::service_jobs::LIMIT,mode(n))?));}
            }
            for name in super::super::super::release_start::ORIGINAL{guard()?;if i.installation.has_entry(name)?{value.starts.push(i.installation.record_exact(name,4096,0o600)?);}else{break;}}
            value.check(i,data,preparation,guard)
        })();
        match result{Ok(())=>Ok(value),Err(error)=>Err::<(),_>(error).and(value.close()).and_then(|_|Err(refused()))}
    }
    fn namespace(&self,i:&Identity,guard:&dyn Fn()->Result<()>)->Result<()>{
        guard()?;i.check()?;if check(&self.global)?!=self.directory||self.current.len()!=6||!matches!(self.old.len(),4|6)||self.job_records.len()!=3||self.starts.len()>4{return Err(refused());}
        for n in 0..6{
            guard()?;let(current,next,old)=names(n)?;let root=self.parent(i,n)?;let record=&self.current[n];
            if record.name!=current||root.has_entry(next)?{return Err(refused());}record.check_bytes(root)?;
            if let Some((_,r))=self.old.iter().find(|(index,_)|*index==n){if r.name!=old{return Err(refused());}r.check_bytes(root)?;}else if root.has_entry(old)?{return Err(refused());}
        }
        for n in [0,1,2,4]{self.previous(n)?;}
        if self.old.iter().any(|(n,_)|*n==3)!=self.old.iter().any(|(n,_)|*n==5){return Err(refused());}
        absent(&i.public,&[STAGE])?;for(stage,_)in service_launchd::names(){absent(&self.global,&[stage])?;}
        for n in 0..4{
            guard()?;if i.installation.has_entry(super::super::super::release_start::CURRENT[n])?{return Err(refused());}
            let name=super::super::super::release_start::ORIGINAL[n];
            if let Some(record)=self.starts.get(n){if record.name!=name{return Err(refused());}record.check_bytes(&i.installation)?;}else if i.installation.has_entry(name)?{return Err(refused());}
        }
        self.jobs.check()?;super::super::super::tls::named(&i.public,JOBS,&self.jobs.file,0,0,0o755)?;
        super::super::super::service_layout::inventory(&self.jobs.file,&JOB_FILES)?;
        self.job_intent.check_bytes(&i.installation)?;for r in &self.job_records{guard()?;r.check_bytes(&self.jobs)?;}guard()
    }
    fn historical(&self,i:&Identity,data:&RecoveryLayoutData,guard:&dyn Fn()->Result<()>)->Result<([[u8;32];2],[u8;32],[u8;32])>{
        guard()?;
        let(publication,context,bundle)=crate::proxy::service_jobs::historical_tree_data(self.jobs.directory(),data.pins[0],i.runtime_binding.signing_team(),i.account.uid,i.account.gid,&data.previous_release)?;
        #[derive(Serialize)]struct JobsIntent{schema:u32,source:[u8;32],context:[u8;32],bundle:[u8;32]}
        let expected=JobsIntent{schema:1,source:old_source(i,data,b"milvago.macos.service-jobs-source.v2"),context,bundle};
        if self.job_intent.bytes()!=serde_json::to_vec(&expected)?||publication.intent_sha256!=crate::sha256_hex(self.job_intent.bytes()){return Err(refused());}
        let(preparation,facts)=preparation::archived_start_data(i,data.pair.0,guard)?.unwrap_or(([0;32],[0;32]));
        let intent=self.previous(0)?;let receipt=self.previous(4)?;let parsed:Intent=read_canonical(intent)?;let published:Receipt=read_canonical(receipt)?;
        if parsed.operation.is_nil()||parsed.operation==uuid::Uuid::max()||parsed.source!=old_source(i,data,b"milvago.macos.service-launchd-source.v1")
            ||parsed.prepared!=publication||parsed.directory!=self.directory||published.schema!=2||published.intent_sha256!=crate::sha256_hex(intent.bytes())
            ||published.prepared!=publication||published.directory!=self.directory||published.jobs!=[self.previous(1)?.persistent,self.previous(2)?.persistent]{return Err(refused());}
        if !match parsed.schema{3=>parsed.preparation.is_none(),4=>preparation!=[0;32]&&parsed.preparation==Some(preparation)&&self.old.len()==6,_=>false}{return Err(refused());}
        for n in 1..3{if self.previous(n)?.bytes()!=self.job_records[n-1].bytes(){return Err(refused());}}
        if self.old.len()==6{
            let pair=self.previous(3)?;let ready=self.previous(5)?;
            let p=Prepared{schema:2,intent:old_witness(intent,0)?,jobs:[FileWitness::of(self.previous(1)?),FileWitness::of(self.previous(2)?)]};
            let r=Ready{schema:2,pair:old_witness(pair,3)?,receipt:FileWitness::of(receipt)};
            if pair.bytes()!=serde_json::to_vec(&p)?||ready.bytes()!=serde_json::to_vec(&r)?{return Err(refused());}
        }
        let publication=[old_witness(intent,0)?,old_witness(receipt,4)?];
        service_start::archive::verify_archived(&i.installation,&self.starts,publication,preparation,facts,guard)?;
        guard()?;Ok((publication,preparation,facts))
    }
    pub(in crate::proxy::policy::installation) fn check(&self,i:&Identity,data:&RecoveryLayoutData,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<()>{
        self.namespace(i,guard)?;
        let bundle=i.runtime_binding.service_jobs_data()?;
        let get=|n|self.current.get(n).ok_or_else(refused);
        for(n,bytes)in expected_data(&i.public,super::super::super::super::service_launchd::stamp(i),data.operation,preparation,self.directory,&bundle,&get)?{
            guard()?;if get(n)?.bytes()!=bytes{return Err(refused());}
        }
        self.historical(i,data,guard)?;self.namespace(i,guard)
    }
    pub(in crate::proxy::policy::installation) fn witnesses(&self,i:&Identity,data:&RecoveryLayoutData,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<([[u8;32];2],[u8;32])>{
        self.check(i,data,preparation,guard)?;let(publication,old_preparation,_)=self.historical(i,data,guard)?;
        let captured=self.starts.iter().enumerate().map(|(n,r)|super::super::super::release_start::original_witness(r,n)).collect::<Result<Vec<_>>>()?;
        let archived=self.starts.iter().map(Record::witness).collect::<Vec<_>>();
        let archive=super::super::super::release_start::archive_digest(data.operation,publication,old_preparation,&captured,&archived)?;
        let result=([self.current[0].witness(),self.current[4].witness()],archive);self.check(i,data,preparation,guard)?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn network_data(&self,i:&Identity,data:&RecoveryLayoutData,preparation:[u8;32],guard:&dyn Fn()->Result<()>)->Result<([[u8;32];2],[[u8;32];2],[u8;32],Node)>{
        self.check(i,data,preparation,guard)?;let(previous,old_preparation,_)=self.historical(i,data,guard)?;
        let result=(previous,[self.current[0].witness(),self.current[4].witness()],old_preparation,self.directory);self.check(i,data,preparation,guard)?;Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{
        let mut result=Ok(());for r in self.current.into_iter().chain(self.old.into_iter().map(|(_,r)|r)).chain(self.starts).chain(self.job_records){result=result.and(r.close());}
        result.and(self.job_intent.close()).and(self.jobs.close()).and(self.global.close())
    }
}
