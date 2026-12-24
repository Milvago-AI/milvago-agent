//! Publish fixed discovery files and resume coordinated publications with intact journals.
use super::*;
use crate::proxy::{service_jobs::{Bundle,Publication},service_launchd::{self,Node,Receipt}};
use serde::{Deserialize,Serialize};
const INTENT:&str="service-launchd.intent.json";
const STAGE: &str = service_launchd::RECEIPT_STAGE;
const PREPARED: &str = "service-launchd.prepared.json";
const READY: &str = "service-launchd.receipt-ready.json";
#[path="install_macos_release_launchd_files.rs"]
pub(in crate::proxy::policy::installation) mod release;
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Intent {
    schema: u32,
    operation: uuid::Uuid,
    source: [u8; 32],
    prepared: Publication,
    directory: Node,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    preparation: Option<[u8; 32]>,
}

// Both exclusive renames preserve the persistent identity and mtime. The protected
// readers also verify single-link regular files, owner, mode and exact bytes.
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct FileWitness {
    node: Node,
    modified: [i64; 2],
}
impl FileWitness {
    fn of(record: &Record) -> Self {
        let m = &record.metadata;
        Self { node: record.persistent, modified: [m.mtime(), m.mtime_nsec()] }
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Prepared {
    schema: u32,
    intent: [u8; 32],
    jobs: [FileWitness; 2],
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Ready {
    schema: u32,
    pair: [u8; 32],
    receipt: FileWitness,
}

pub(in crate::proxy::policy::installation) enum Mode {
    Fresh(Option<[u8; 32]>),
    Resume(Recovery),
}

pub(in crate::proxy::policy::installation) struct Recovery {
    intent: Record,
    parsed: Intent,
    pair: Option<Pair>,
    ready: Option<ReceiptStage>,
}
struct Pair {
    journal: Record,
    jobs: [Record; 2],
}
impl Pair {
    fn durable(&self, paths: &Paths<'_>, lease: &impl Fn() -> Result<()>) -> Result<()> {
        for job in &self.jobs {
            lease()?;
            job.durable(paths.global)?;
        }
        lease()?;
        self.journal.durable(paths.installation)
    }
}
struct ReceiptStage {
    journal: Record,
    receipt: Record,
}
struct Paths<'a> {
    public: &'a RootDirectory,
    installation: &'a RootDirectory,
    global: &'a RootDirectory,
}
fn check(global:&RootDirectory)->Result<Node>{if global.private{return Err(refused());}global.check()?;Ok(service_launchd::directory(global.directory())?)}
fn entry(parent:&RootDirectory,name:&'static str,bytes:&[u8],lease:&impl Fn()->Result<()>)->Result<Record>{
    check(parent)?;if !service_launchd::names().iter().any(|(stage,_)|*stage==name)||bytes.is_empty()||bytes.len()>crate::proxy::service_jobs::LIMIT{return Err(refused());}
    let c=std::ffi::CString::new(name)?;
    lease()?;
    let fd=unsafe{libc::openat(parent.file.as_raw_fd(),c.as_ptr(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if fd<0{return Err(std::io::Error::last_os_error().into());}let mut file=unsafe{File::from_raw_fd(fd)};let m=crate::protected_unix::acl_metadata(&file)?;
    if !m.is_file()||m.uid()!=0||m.gid()!=0||m.nlink()!=1||m.mode()&0o7777!=0o600{return Err(refused());}
    lease()?;file.write_all(bytes)?;lease()?;if unsafe{libc::fchmod(file.as_raw_fd(),0o644)}!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&file)?;sync(&parent.file)?;let record=parent.record(name,crate::proxy::service_jobs::LIMIT,false)?;
    if record.bytes()!=bytes||(record.metadata.dev(),record.metadata.ino())!=(m.dev(),m.ino())||record.metadata.gid()!=0||record.metadata.mode()&0o7777!=0o644{return Err(refused());}
    close(file)?;record.durable(parent)?;Ok(record)
}
fn promote(parent:&RootDirectory,record:&Record,final_name:&'static str,receipt:bool,lease:&impl Fn()->Result<()>)->Result<Record>{
    parent.check()?;record.check(parent)?;
    let allowed=if receipt{!parent.private&&record.name==STAGE&&final_name==service_launchd::RECEIPT}
        else{check(parent)?;service_launchd::names().contains(&(record.name,final_name)) || (record.name,final_name)==crate::proxy::service_release_job::names()};
    if !allowed{return Err(refused());}
    let before=crate::protected_unix::acl_metadata(&record.file)?;let old=std::ffi::CString::new(record.name)?;let new=std::ffi::CString::new(final_name)?;
    lease()?;
    #[cfg(target_os="macos")]
    let renamed=unsafe{libc::renameatx_np(parent.file.as_raw_fd(),old.as_ptr(),parent.file.as_raw_fd(),new.as_ptr(),libc::RENAME_EXCL)};
    #[cfg(all(test,target_os="linux"))]
    let renamed=unsafe{libc::renameat2(parent.file.as_raw_fd(),old.as_ptr(),parent.file.as_raw_fd(),new.as_ptr(),libc::RENAME_NOREPLACE)};
    #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]
    let renamed=-1;
    if renamed!=0{return Err(std::io::Error::last_os_error().into());}
    sync(&parent.file)?;let current=parent.record(final_name,if receipt{service_launchd::LIMIT}else{crate::proxy::service_jobs::LIMIT},false)?;
    if FileWitness::of(record)!=FileWitness::of(&current)||(before.dev(),before.ino())!=(current.metadata.dev(),current.metadata.ino())||current.bytes()!=record.bytes()||current.metadata.gid()!=0||current.metadata.mode()&0o7777!=0o644
        ||identity(&crate::protected_unix::acl_metadata(&record.file)?)!=identity(&current.metadata){return Err(refused());}
    current.durable(parent)?;Ok(current)
}
pub(in crate::proxy::policy::installation) fn release_job(global: &RootDirectory, guard: &impl Fn() -> Result<()>,
    pure: &impl Fn() -> Result<()>) -> Result<Record> {
    let (stage, name) = crate::proxy::service_release_job::names();
    let bytes = crate::proxy::service_release_job::plist();
    check(global)?; guard()?; pure()?;
    let current = if global.has_entry(name)? {
        if global.has_entry(stage)? { return Err(refused()); }
        global.record_exact(name, service_launchd::LIMIT, 0o644)?
    } else {
        let staged = if global.has_entry(stage)? { global.record_exact(stage, service_launchd::LIMIT, 0o644)? }
            else { global.create_leased(stage, &bytes, 0o644, pure)? };
        if staged.bytes() != bytes { return Err(refused()); }
        staged.durable(global)?;
        guard()?; staged.check_bytes(global)?;
        let result = promote(global, &staged, name, false, pure);
        let closed = staged.close(); let value = result?; closed?; value
    };
    if current.bytes() != bytes { return Err(refused()); }
    current.durable(global)?; guard()?; current.check_bytes(global)?;
    if global.has_entry(stage)? { return Err(refused()); } pure()?;
    Ok(current)
}

pub(in crate::proxy::policy::installation) struct Published {
    value: Receipt,
    intent: Record,
    receipt: Record,
    retained: Option<(Pair, Record)>,
}
impl Published{
    pub(in crate::proxy::policy::installation) fn check(&self,installation:&RootDirectory,public:&RootDirectory)->Result<()>{self.intent.check_bytes(installation)?;self.receipt.check_bytes(public)}
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> {
        let original = self.intent.close().and(self.receipt.close());
        if let Some((Pair { journal, jobs: [agent, maintenance] }, ready)) = self.retained {
            original.and(agent.close()).and(maintenance.close()).and(journal.close()).and(ready.close())
        } else {
            original
        }
    }
    pub(in crate::proxy::policy::installation) fn witnesses(&self)->[[u8;32];2]{[&self.intent,&self.receipt].map(Record::witness)}
    pub(in crate::proxy::policy::installation) fn check_at(&self,public:&RootDirectory,installation:&RootDirectory,global:&RootDirectory,bundle:&Bundle)->Result<()>{
        self.check(installation,public)?;
        if check(global)?!=self.value.directory||public.has_entry(STAGE)?{return Err(refused());}
        for (stage,_) in service_launchd::names(){if global.has_entry(stage)?{return Err(refused());}}
        if let Some((pair, ready)) = &self.retained {
            pair.journal.check_bytes(installation)?;
            ready.check_bytes(installation)?;
            for job in &pair.jobs { job.check_bytes(global)?; }
        } else {
            absent(installation, &[PREPARED, READY])?;
        }
        if service_launchd::verify_at(public.directory(),global.directory(),bundle)?!=self.value{return Err(refused());}
        self.check(installation,public)
    }
    pub(in crate::proxy::policy::installation) fn durable_at(&self,public:&RootDirectory,installation:&RootDirectory,global:&RootDirectory,bundle:&Bundle,lease:&impl Fn()->Result<()>)->Result<()>{
        self.check_at(public,installation,global,bundle)?;
        lease()?;
        self.intent.durable(installation)?;
        lease()?;
        self.receipt.durable(public)?;
        if let Some((pair, ready)) = &self.retained {
            pair.durable(&Paths { public, installation, global }, lease)?;
            lease()?;
            ready.durable(installation)?;
        }
        lease()?;
        sync(&global.file)?;
        self.check_at(public,installation,global,bundle)?;
        lease()
    }
}
// Withdrawal keeps publication provenance independent of mutable job locators.
// This reader never creates a journal, promotes a path or assumes a job is loaded.
pub(in crate::proxy::policy::installation) struct Origin {
    value:Receipt, intent:Record, receipt:Record,
    pair:Option<(Record,Record,[FileWitness;2])>,
}
impl Origin {
    pub(in crate::proxy::policy::installation) fn witnesses(&self)->[[u8;32];2]{[&self.intent,&self.receipt].map(Record::witness)}
    pub(in crate::proxy::policy::installation) fn check(&self,public:&RootDirectory,installation:&RootDirectory,global:&RootDirectory,bundle:&Bundle)->Result<()> {
        Paths{public,installation,global}.check()?;
        self.intent.check_bytes(installation)?;self.receipt.check_bytes(public)?;
        if check(global)?!=self.value.directory || public.has_entry(STAGE)?
            || crate::proxy::service_jobs::verify_bundle(public.directory(),bundle)?!=self.value.prepared { return Err(refused()); }
        for (stage,_)in service_launchd::names(){if global.has_entry(stage)?{return Err(refused());}}
        if let Some((prepared,ready,_))=&self.pair {prepared.check_bytes(installation)?;ready.check_bytes(installation)?;}
        else {absent(installation,&[PREPARED,READY])?;}
        self.intent.check_bytes(installation)?;self.receipt.check_bytes(public)
    }
    pub(in crate::proxy::policy::installation) fn durable(&self,public:&RootDirectory,installation:&RootDirectory,lease:&impl Fn()->Result<()>)->Result<()> {
        for (record,parent) in [(&self.intent,installation),(&self.receipt,public)] {lease()?;record.durable(parent)?;lease()?;}
        if let Some((prepared,ready,_))=&self.pair {for record in [prepared,ready] {lease()?;record.durable(installation)?;lease()?;}}
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn matches_job(&self,index:usize,record:&Record,bundle:&Bundle)->Result<()> {
        let node=self.value.jobs.get(index).ok_or_else(refused)?;
        let (_,bytes)=bundle.files().nth(index).ok_or_else(refused)?;
        if record.persistent!=*node || record.metadata.uid()!=0 || record.metadata.gid()!=0
            ||record.metadata.nlink()!=1 ||record.metadata.mode()&0o7777!=0o644 ||record.bytes()!=bytes {return Err(refused());}
        if let Some((_,_,jobs))=&self.pair {if FileWitness::of(record)!=jobs[index]{return Err(refused());}}
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> {
        let result=self.intent.close().and(self.receipt.close());
        if let Some((prepared,ready,_))=self.pair {result.and(prepared.close()).and(ready.close())}else{result}
    }
}
pub(in crate::proxy::policy::installation) fn reopen_origin(public:&RootDirectory,installation:&RootDirectory,global:&RootDirectory,
    source:[u8;32],preparation:[u8;32],bundle:&Bundle)->Result<Origin> {
    let directory=Paths{public,installation,global}.check()?;
    let intent=installation.record_exact(INTENT,service_launchd::LIMIT,0o600)?;
    let parsed:Intent=read_canonical(&intent)?;
    let receipt=public.record_exact(service_launchd::RECEIPT,service_launchd::LIMIT,0o644)?;
    let value:Receipt=read_canonical(&receipt)?;
    let prepared=crate::proxy::service_jobs::verify_bundle(public.directory(),bundle)?;
    if source==[0;32] || parsed.source!=source || parsed.operation.is_nil() ||parsed.operation==uuid::Uuid::max()
        || parsed.directory!=directory ||value.schema!=2 ||value.directory!=directory
        ||value.prepared!=parsed.prepared ||value.prepared!=prepared ||value.intent_sha256!=crate::sha256_hex(intent.bytes())
        ||value.jobs[0]==value.jobs[1] ||value.jobs.iter().any(|node|node.inode==0||node.volume!=directory.volume) {return Err(refused());}
    let pair=if paired(installation,&parsed,preparation)?{
            let staged=installation.record_exact(PREPARED,service_launchd::LIMIT,0o600)?;
            let before:Prepared=read_canonical(&staged)?;
            let ready=installation.record_exact(READY,service_launchd::LIMIT,0o600)?;
            let after:Ready=read_canonical(&ready)?;
            if before.schema!=2 ||before.intent!=intent.witness() ||before.jobs.map(|job|job.node)!=value.jobs
                ||after.schema!=2 ||after.pair!=staged.witness() ||after.receipt!=FileWitness::of(&receipt) {return Err(refused());}
            Some((staged,ready,before.jobs))
    }else{None};
    let origin=Origin{value,intent,receipt,pair};origin.check(public,installation,global,bundle)?;Ok(origin)
}

pub(in crate::proxy::policy::installation) fn reopen(public:&RootDirectory,installation:&RootDirectory,global:&RootDirectory,source:[u8;32],preparation:[u8;32],bundle:&Bundle)->Result<Published>{
    let paths = Paths { public, installation, global };
    let intent = installation.record_exact(INTENT, service_launchd::LIMIT, 0o600)?;
    let parsed: Intent = read_canonical(&intent)?;
    if parsed.operation.is_nil() || parsed.operation==uuid::Uuid::max() || source == [0; 32] || parsed.source != source || parsed.directory != paths.check()? {
        return Err(refused());
    }
    if paired(installation,&parsed,preparation)? {
        return Recovery::load(&paths, intent, parsed, bundle)?.completed(&paths, bundle);
    }
    if parsed.schema != 3 || parsed.preparation.is_some() { return Err(refused()); }
    // Uncoordinated schema3 publications have neither paired journal.
    absent(installation, &[PREPARED, READY])?;
    let receipt = public.record_exact(service_launchd::RECEIPT, service_launchd::LIMIT, 0o644)?;
    let value = service_launchd::verify_at(public.directory(), global.directory(), bundle)?;
    if parsed.prepared != value.prepared || parsed.directory != value.directory
        || value.intent_sha256 != crate::sha256_hex(intent.bytes()) || serde_json::to_vec(&value)? != receipt.bytes()
    {
        return Err(refused());
    }
    let publication = Published { value, intent, receipt, retained: None };
    publication.check_at(public, installation, global, bundle)?;
    Ok(publication)
}
// Schema3 was also emitted by the paired publisher before preparation binding.
// Authenticate the entire pair when present; a partial pair is never legacy.
fn paired(installation:&RootDirectory,parsed:&Intent,preparation:[u8;32])->Result<bool>{
    match parsed.schema{
        3 if parsed.preparation.is_none()=>match(installation.has_entry(PREPARED)?,installation.has_entry(READY)?){
            (false,false)=>Ok(false),(true,true)=>Ok(true),_=>Err(refused()),
        },
        4 if preparation!=[0;32]&&parsed.preparation==Some(preparation)=>Ok(true),
        _=>Err(refused()),
    }
}
fn absent(directory: &RootDirectory, names: &[&str]) -> Result<()> {
    for name in names {
        if directory.has_entry(name)? { return Err(refused()); }
    }
    Ok(())
}

pub(in crate::proxy::policy::installation) fn require_fresh_private(installation: &RootDirectory) -> Result<()> {
    absent(installation, &[INTENT, PREPARED, READY])
}

fn no_start_records(installation: &RootDirectory) -> Result<()> {
    for job in service_launchd::Job::ALL {
        let (intent, accepted) = super::super::service_start::names(job);
        absent(installation, &[intent, accepted])?;
    }
    Ok(())
}

fn check_named(record: &Record, directory: &RootDirectory, names: (&str, &str)) -> Result<()> {
    let other = if record.name == names.0 { names.1 } else if record.name == names.1 { names.0 } else { return Err(refused()); };
    record.check_bytes(directory)?;
    absent(directory, &[other])
}

fn receipt_value(intent: &Record, parsed: &Intent, pair: &Pair) -> Receipt {
    Receipt {
        schema: 2,
        intent_sha256: crate::sha256_hex(intent.bytes()),
        prepared: parsed.prepared.clone(),
        directory: parsed.directory,
        jobs: pair.jobs.each_ref().map(|job| job.persistent),
    }
}

fn read_canonical<T: serde::de::DeserializeOwned + Serialize>(record: &Record) -> Result<T> {
    let parsed = serde_json::from_slice(record.bytes())?;
    if serde_json::to_vec(&parsed)? != record.bytes() { return Err(refused()); }
    Ok(parsed)
}

impl Paths<'_> {
    fn check(&self) -> Result<Node> {
        if self.public.private || !self.installation.private { return Err(refused()); }
        self.public.check()?;
        self.installation.check()?;
        check(self.global)
    }
}

impl Recovery {
    pub(in crate::proxy::policy::installation) fn capture(
        public: &RootDirectory, installation: &RootDirectory, global: &RootDirectory,
        source: [u8; 32], preparation: [u8; 32], bundle: &Bundle,
    ) -> Result<Option<Self>> {
        if !installation.has_entry(INTENT)? { return Ok(None); }
        let paths = Paths { public, installation, global };
        let intent = installation.record_exact(INTENT, service_launchd::LIMIT, 0o600)?;
        let parsed: Intent = read_canonical(&intent)?;
        if parsed.schema != 4 || parsed.operation.is_nil() || parsed.source != source || source == [0; 32]
            || preparation == [0; 32] || parsed.preparation != Some(preparation) || parsed.directory != paths.check()?
        {
            return Err(refused());
        }
        no_start_records(installation)?;
        let recovery = Self::load(&paths, intent, parsed, bundle)?;
        recovery.check_publication(&paths)?;
        Ok(Some(recovery))
    }

    fn load(paths: &Paths<'_>, intent: Record, parsed: Intent, bundle: &Bundle) -> Result<Self> {
        let Paths { public, installation, global } = *paths;
        let layout = service_launchd::recovery_at(public.directory(), global.directory(), bundle)?;
        if layout.directory != parsed.directory || layout.prepared != parsed.prepared {
            return Err(refused());
        }
        let pair = if let Some([(agent, agent_node), (maintenance, maintenance_node)]) = layout.jobs {
            let journal = installation.record_exact(PREPARED, service_launchd::LIMIT, 0o600)?;
            let staged: Prepared = read_canonical(&journal)?;
            let jobs = [
                global.record_exact(agent, crate::proxy::service_jobs::LIMIT, 0o644)?,
                global.record_exact(maintenance, crate::proxy::service_jobs::LIMIT, 0o644)?,
            ];
            if staged.schema != 2 || staged.intent != intent.witness() || staged.jobs != jobs.each_ref().map(FileWitness::of)
                || staged.jobs.map(|job| job.node) != [agent_node, maintenance_node]
                || !jobs.iter().zip(bundle.files()).all(|(record, (_, bytes))| record.bytes() == bytes)
            {
                return Err(refused());
            }
            Some(Pair { journal, jobs })
        } else {
            None
        };
        let ready = if let Some((name, node)) = layout.receipt {
            let pair = pair.as_ref().ok_or_else(refused)?;
            let journal = installation.record_exact(READY, service_launchd::LIMIT, 0o600)?;
            let staged: Ready = read_canonical(&journal)?;
            let receipt = public.record_exact(name, service_launchd::LIMIT, 0o644)?;
            if staged.schema != 2 || staged.pair != pair.journal.witness() || staged.receipt != FileWitness::of(&receipt)
                || staged.receipt.node != node || receipt.bytes() != serde_json::to_vec(&receipt_value(&intent, &parsed, pair))?
            {
                return Err(refused());
            }
            Some(ReceiptStage { journal, receipt })
        } else {
            None
        };
        let recovery = Self { intent, parsed, pair, ready };
        recovery.check_paths(paths)?;
        Ok(recovery)
    }

    pub(in crate::proxy::policy::installation) fn check(
        &self, public: &RootDirectory, installation: &RootDirectory, global: &RootDirectory,
    ) -> Result<()> {
        self.check_publication(&Paths { public, installation, global })
    }

    fn check_intent(&self, paths: &Paths<'_>) -> Result<()> {
        if paths.check()? != self.parsed.directory { return Err(refused()); }
        self.intent.check_bytes(paths.installation)
    }

    fn check_publication(&self, paths: &Paths<'_>) -> Result<()> {
        if self.parsed.preparation.is_some() { no_start_records(paths.installation)?; }
        self.check_paths(paths)
    }

    fn check_paths(&self, paths: &Paths<'_>) -> Result<()> {
        self.check_intent(paths)?;
        if let Some(pair) = &self.pair {
            pair.journal.check_bytes(paths.installation)?;
            for (record, names) in pair.jobs.iter().zip(service_launchd::names()) {
                check_named(record, paths.global, names)?;
            }
        } else {
            absent(paths.installation, &[PREPARED])?;
            for (stage, name) in service_launchd::names() { absent(paths.global, &[stage, name])?; }
        }
        if let Some(ready) = &self.ready {
            ready.journal.check_bytes(paths.installation)?;
            check_named(&ready.receipt, paths.public, (STAGE, service_launchd::RECEIPT))?;
        } else {
            absent(paths.installation, &[READY])?;
            absent(paths.public, &[STAGE, service_launchd::RECEIPT])?;
        }
        Ok(())
    }

    fn resync(&self, paths: &Paths<'_>, lease: &impl Fn() -> Result<()>) -> Result<()> {
        lease()?;
        self.intent.durable(paths.installation)?;
        if let Some(pair) = &self.pair {
            pair.durable(paths, lease)?;
        }
        if let Some(ready) = &self.ready {
            lease()?;
            ready.receipt.durable(paths.public)?;
            lease()?;
            ready.journal.durable(paths.installation)?;
        }
        self.check_publication(paths)?;
        lease()
    }

    fn stage_pair(&mut self, paths: &Paths<'_>, bundle: &Bundle, guard: &mut impl FnMut(bool) -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<()> {
        let [(agent_stage, agent), (maintenance_stage, maintenance)] = service_launchd::names();
        let mut bytes = bundle.files().map(|(_, bytes)| bytes);
        guard(false)?;
        self.check_publication(paths)?;
        let first = entry(paths.global, agent_stage, bytes.next().ok_or_else(refused)?, lease)?;
        guard(false)?;
        self.check_intent(paths)?;
        if self.parsed.preparation.is_some() { no_start_records(paths.installation)?; }
        check_named(&first, paths.global, (agent_stage, agent))?;
        absent(paths.global, &[maintenance_stage, maintenance])?;
        absent(paths.installation, &[PREPARED, READY])?;
        absent(paths.public, &[STAGE, service_launchd::RECEIPT])?;
        let second = entry(paths.global, maintenance_stage, bytes.next().ok_or_else(refused)?, lease)?;
        let jobs = [first, second];
        for (record, names) in jobs.iter().zip(service_launchd::names()) { check_named(record, paths.global, names)?; }
        let prepared = Prepared { schema: 2, intent: self.intent.witness(), jobs: jobs.each_ref().map(FileWitness::of) };
        let journal = paths.installation.create_leased(PREPARED, &serde_json::to_vec(&prepared)?, 0o600, lease)?;
        self.pair = Some(Pair { journal, jobs });
        #[cfg(test)] fault(Fault::LaunchdStaged)?;
        Ok(())
    }

    fn finish(mut self, paths: &Paths<'_>, bundle: &Bundle, mut guard: impl FnMut(bool) -> Result<()>, lease: &impl Fn() -> Result<()>) -> Result<Published> {
        if self.pair.is_none() { self.stage_pair(paths, bundle, &mut guard, lease)?; }
        for (index, (_, name)) in service_launchd::names().into_iter().enumerate() {
            guard(false)?;
            self.check_publication(paths)?;
            let job = &mut self.pair.as_mut().ok_or_else(refused)?.jobs[index];
            if job.name != name {
                let promoted = promote(paths.global, job, name, false, lease)?;
                std::mem::replace(job, promoted).close()?;
                #[cfg(test)] if index == 0 { fault(Fault::LaunchdFirst)?; }
            }
        }
        #[cfg(test)] fault(Fault::LaunchdPair)?;
        guard(true)?;
        self.check_publication(paths)?;
        let pair = self.pair.as_ref().ok_or_else(refused)?;
        let value = receipt_value(&self.intent, &self.parsed, pair);
        if self.ready.is_none() {
            let receipt = paths.public.create_leased(STAGE, &serde_json::to_vec(&value)?, 0o644, lease)?;
            let ready = Ready { schema: 2, pair: pair.journal.witness(), receipt: FileWitness::of(&receipt) };
            let journal = paths.installation.create_leased(READY, &serde_json::to_vec(&ready)?, 0o600, lease)?;
            self.ready = Some(ReceiptStage { journal, receipt });
            #[cfg(test)] fault(Fault::LaunchdReceipt)?;
        }
        guard(true)?;
        self.check_publication(paths)?;
        let ready = self.ready.as_mut().ok_or_else(refused)?;
        if ready.receipt.name == STAGE {
            let promoted = promote(paths.public, &ready.receipt, service_launchd::RECEIPT, true, lease)?;
            std::mem::replace(&mut ready.receipt, promoted).close()?;
            #[cfg(test)] fault(Fault::LaunchdPublished)?;
        }
        guard(false)?;
        self.check_publication(paths)?;
        if service_launchd::verify_at(paths.public.directory(), paths.global.directory(), bundle)? != value { return Err(refused()); }
        #[cfg(test)] fault(Fault::LaunchdComplete)?;
        guard(true)?;
        self.check_publication(paths)?;
        let publication = self.completed(paths, bundle)?;
        lease()?;
        Ok(publication)
    }

    fn completed(self, paths: &Paths<'_>, bundle: &Bundle) -> Result<Published> {
        let pair = self.pair.ok_or_else(refused)?;
        let value = receipt_value(&self.intent, &self.parsed, &pair);
        let ReceiptStage { journal: ready, receipt } = self.ready.ok_or_else(refused)?;
        if receipt.name != service_launchd::RECEIPT { return Err(refused()); }
        let publication = Published { value, intent: self.intent, receipt, retained: Some((pair, ready)) };
        publication.check_at(paths.public, paths.installation, paths.global, bundle)?;
        Ok(publication)
    }
}

pub(in crate::proxy::policy::installation) fn publish(
    public: &RootDirectory, installation: &RootDirectory, global: &RootDirectory,
    source: [u8; 32], bundle: &Bundle, mode: Mode, mut guard: impl FnMut(bool) -> Result<()>, lease: &impl Fn() -> Result<()>,
) -> Result<Published> {
    let paths = Paths { public, installation, global };
    guard(false)?;
    let prepared = crate::proxy::service_jobs::verify_bundle(public.directory(), bundle)?;
    let transaction = match mode {
        Mode::Fresh(preparation) => {
            let directory = paths.check()?;
            let fresh = || {
                if source == [0; 32] || preparation == Some([0; 32]) || directory != paths.check()? { return Err(refused()); }
                require_fresh_private(installation)?;
                if preparation.is_some() { no_start_records(installation)?; }
                service_launchd::require_undiscovered(public.directory(), global.directory())?;
                Ok(())
            };
            fresh()?;
            guard(true)?;
            fresh()?;
            let parsed = Intent { schema: if preparation.is_some() { 4 } else { 3 },
                operation: uuid::Uuid::new_v4(), source, prepared, directory, preparation };
            let intent = installation.create_leased(INTENT, &serde_json::to_vec(&parsed)?, 0o600, lease)?;
            #[cfg(test)] fault(Fault::LaunchdIntent)?;
            Recovery { intent, parsed, pair: None, ready: None }
        }
        Mode::Resume(transaction) => {
            if transaction.parsed.source != source || transaction.parsed.prepared != prepared { return Err(refused()); }
            transaction.check_publication(&paths)?;
            transaction.resync(&paths, lease)?;
            transaction
        }
    };
    transaction.finish(&paths, bundle, guard, lease)
}
