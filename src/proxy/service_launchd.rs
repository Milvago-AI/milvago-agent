//! Observe the two fixed discovery files and their complete publication witness.
//! This cannot attest launchd's in-memory jobs or authorize their activation.
use crate::protected_unix::Directory;
use super::service_jobs::{self,Bundle,Publication};
use serde::{Deserialize,Serialize};
use std::{fs::Metadata,io::{self,Read},os::{fd::IntoRawFd,unix::fs::MetadataExt}};
pub(super) const RECEIPT:&str="service-launchd.json";
pub(super) const RECEIPT_STAGE: &str = ".service-launchd.pending";
pub(super) const RETIREMENT: &str = "service-retirement.json";
pub(super) const PROVIDER_RETIREMENT: &str = "provider-retirement.json";
pub(super) const PROVIDER_RETIREMENT_STAGE: &str = ".provider-retirement.pending";
pub(super) const RELEASE_MUTATION: &str = "release-mutation.json";
pub(super) const LIMIT:usize=4096;
pub(super) const DIRECTORY:&str="/Library/LaunchDaemons";

#[derive(Clone,Copy,Debug,PartialEq,Eq,Serialize)]
#[serde(rename_all="snake_case")]
pub(super) enum Job{Agent,Maintenance}
impl Job{
    pub(super) const ALL:[Self;2]=[Self::Agent,Self::Maintenance];
    pub(super) fn index(self)->usize{match self{Self::Agent=>0,Self::Maintenance=>1}}
    pub(super) fn label(self)->&'static str{
        names()[self.index()].1.strip_suffix(".plist").expect("fixed job suffix")
    }
    pub(super) fn target(self)->String{
        format!("system/{}",self.label())
    }
    #[cfg(target_os="macos")]
    pub(super) fn path(self)->std::path::PathBuf{std::path::Path::new(DIRECTORY).join(names()[self.index()].1)}
}
pub(super) fn release_job_loaded(labels: &std::collections::BTreeSet<String>) -> bool {
    labels.contains(service_jobs::CoordinatorJob::label()) || Job::ALL.iter().any(|job| labels.contains(job.label()))
}

#[cfg(test)]
#[test]
fn release_checks_idle_agent_maintenance_and_coordinator_registrations() {
    let mut labels = std::collections::BTreeSet::from(["com.apple.unrelated".to_owned()]);
    let edition = crate::extension_update::EDITION;
    let other = if edition == "community" { "commercial" } else { "community" };
    for suffix in ["agent", "tls-maintenance", "network-lifecycle"] {
        labels.insert(format!("ai.milvago.{other}.{suffix}"));
        assert!(!release_job_loaded(&labels));
        let installed = format!("ai.milvago.{edition}.{suffix}");
        labels.insert(installed.clone());
        assert!(release_job_loaded(&labels));
        assert!(labels.remove(&installed));
    }
}

pub(super) fn names()->[(&'static str,&'static str);2]{
    if crate::extension_update::EDITION=="community"{[
        (".ai.milvago.community.agent.pending","ai.milvago.community.agent.plist"),
        (".ai.milvago.community.tls-maintenance.pending","ai.milvago.community.tls-maintenance.plist"),
    ]}else{[
        (".ai.milvago.commercial.agent.pending","ai.milvago.commercial.agent.plist"),
        (".ai.milvago.commercial.tls-maintenance.pending","ai.milvago.commercial.tls-maintenance.plist"),
    ]}
}
fn refused()->io::Error{io::Error::other("native service job publication requires reconciliation")}
pub(super) type Node=crate::macos_file_identity::PersistentIdentity;
#[derive(Serialize,Deserialize,PartialEq,Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Receipt{pub schema:u32,pub intent_sha256:String,pub prepared:Publication,pub directory:Node,pub jobs:[Node;2]}
fn stamp(m:&Metadata)->(u64,u64,u32,u32,u32,u64,u64,i64,i64,i64,i64){(m.dev(),m.ino(),m.uid(),m.gid(),m.mode(),m.nlink(),m.len(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec())}
pub(super) fn directory(tree:&Directory)->io::Result<Node>{
    let m=tree.metadata()?;if m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o755||m.ino()==0{return Err(refused());}tree.persistent_identity()
}
pub(super) fn require_undiscovered(public:&Directory,launchd:&Directory)->io::Result<()>{
    let original=directory(launchd)?;
    for (stage,final_name) in names(){
        launchd.require_absent(stage)?;
        launchd.require_absent(final_name)?;
    }
    public.require_absent(RECEIPT)?;
    public.require_absent(RECEIPT_STAGE)?;
    if directory(launchd)?!=original{return Err(refused());}
    Ok(())
}
#[cfg(target_os="macos")]
pub(super) fn require_undiscovered_at_boot_path(public:&Directory)->io::Result<()>{
    let path=std::path::Path::new("/Library/LaunchDaemons");
    let launchd=Directory::open(path,0,false)?;
    require_undiscovered(public,&launchd)?;
    let named=Directory::open(path,0,false)?;
    if !launchd.same_directory(&named)?{return Err(refused());}
    require_undiscovered(public,&named)?;
    let a=launchd.close();let b=named.close();a.and(b)
}
fn read(tree:&Directory,name:&str,limit:usize)->io::Result<(Vec<u8>,Node)>{
    let mut file=tree.open_regular(name,limit,false)?;let before=crate::protected_unix::acl_metadata(&file)?;
    if before.uid()!=0||before.gid()!=0||before.mode()&0o7777!=0o644||before.ino()==0{return Err(refused());}
    let mut bytes=Vec::new();Read::by_ref(&mut file).take(limit as u64+1).read_to_end(&mut bytes)?;
    if bytes.len()>limit||bytes.len()as u64!=before.len()||stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(&file)?){return Err(refused());}
    let named=tree.open_regular(name,limit,false)?;
    if stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(&named)?){return Err(refused());}
    let node=Node::of_file(&file)?;if stamp(&before)!=stamp(&crate::protected_unix::acl_metadata(&file)?){return Err(refused());}
    let a=unsafe{libc::close(file.into_raw_fd())};let b=unsafe{libc::close(named.into_raw_fd())};
    if a!=0||b!=0{return Err(refused());}Ok((bytes,node))
}

#[derive(PartialEq, Eq)]
pub(super) struct RecoveryLayout {
    pub directory: Node,
    pub prepared: Publication,
    pub jobs: Option<[(&'static str, Node); 2]>,
    pub receipt: Option<(&'static str, Node)>,
}

fn one_of(
    tree: &Directory, pending: &'static str, final_name: &'static str, limit: usize,
) -> io::Result<Option<(&'static str, Vec<u8>, Node)>> {
    match read(tree, final_name, limit) {
        Ok((bytes, node)) => {
            tree.require_absent(pending)?;
            Ok(Some((final_name, bytes, node)))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let candidate = match read(tree, pending, limit) {
                Ok((bytes, node)) => Some((pending, bytes, node)),
                Err(error) if error.kind() == io::ErrorKind::NotFound => None,
                Err(error) => return Err(error),
            };
            tree.require_absent(final_name)?;
            if candidate.is_none() { tree.require_absent(pending)?; }
            Ok(candidate)
        }
        Err(error) => Err(error),
    }
}

// This is the public view available under the service UID. Root separately
// authenticates the original inodes against the private publication journals.
pub(super) fn recovery_at(public: &Directory, launchd: &Directory, bundle: &Bundle) -> io::Result<RecoveryLayout> {
    let prepared = service_jobs::verify_bundle(public, bundle)?;
    let original = directory(launchd)?;
    let [(agent_stage, agent_name), (maintenance_stage, maintenance_name)] = names();
    let agent = one_of(launchd, agent_stage, agent_name, service_jobs::LIMIT)?;
    let maintenance = one_of(launchd, maintenance_stage, maintenance_name, service_jobs::LIMIT)?;
    let receipt = one_of(public, RECEIPT_STAGE, RECEIPT, LIMIT)?;
    let jobs = match (agent, maintenance) {
        (None, None) if receipt.is_none() => None,
        (Some((agent, agent_bytes, agent_node)), Some((maintenance, maintenance_bytes, maintenance_node))) => {
            if !bundle.files().zip([&agent_bytes, &maintenance_bytes]).all(|((_, expected), bytes)| bytes.as_slice() == expected)
                || agent_node == maintenance_node || (agent == agent_stage && maintenance == maintenance_name)
                || (receipt.is_some() && (agent != agent_name || maintenance != maintenance_name))
            {
                return Err(refused());
            }
            if let Some((_, bytes, _)) = &receipt {
                if decode_receipt(bytes, &prepared, original)?.jobs != [agent_node, maintenance_node] {
                    return Err(refused());
                }
            }
            Some([(agent, agent_node), (maintenance, maintenance_node)])
        }
        _ => return Err(refused()),
    };
    if directory(launchd)? != original || service_jobs::verify_bundle(public, bundle)? != prepared {
        return Err(refused());
    }
    Ok(RecoveryLayout { directory: original, prepared, jobs, receipt: receipt.map(|(name, _, node)| (name, node)) })
}

#[cfg(target_os = "macos")]
pub(super) fn verify_recovery_at_boot_path(public: &Directory, bundle: &Bundle) -> io::Result<()> {
    let path = std::path::Path::new(DIRECTORY);
    let launchd = Directory::open(path, 0, false)?;
    let observed = recovery_at(public, &launchd, bundle)?;
    let named = Directory::open(path, 0, false)?;
    if !launchd.same_directory(&named)? || recovery_at(public, &named, bundle)? != observed {
        return Err(refused());
    }
    let a = launchd.close();
    let b = named.close();
    a.and(b)
}

fn decode_receipt(bytes: &[u8], prepared: &Publication, directory: Node) -> io::Result<Receipt> {
    let receipt: Receipt = serde_json::from_slice(bytes).map_err(|_| refused())?;
    let hash = receipt.intent_sha256.as_bytes();
    if receipt.schema != 2 || &receipt.prepared != prepared || receipt.directory != directory
        || receipt.jobs.iter().any(|node| node.inode == 0) || receipt.jobs[0] == receipt.jobs[1]
        || hash.len() != 64 || !hash.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
        || hash.iter().all(|b| *b == b'0') || serde_json::to_vec(&receipt).map_err(|_| refused())? != bytes
    {
        return Err(refused());
    }
    Ok(receipt)
}

pub(super) fn verify_at(public:&Directory,launchd:&Directory,bundle:&Bundle)->io::Result<Receipt>{
    let prepared=service_jobs::verify_bundle(public,bundle)?;let node=directory(launchd)?;
    let original=read(public,RECEIPT,LIMIT)?;
    let receipt=decode_receipt(&original.0,&prepared,node)?;
    for _ in 0..2{
        for(index,((pending,name),(_,expected)))in names().into_iter().zip(bundle.files()).enumerate(){
            let(actual,identity)=read(launchd,name,service_jobs::LIMIT)?;
            if actual!=expected||identity!=receipt.jobs[index]{return Err(refused());}
            launchd.require_absent(pending)?;
        }
        public.require_absent(RECEIPT_STAGE)?;
        if directory(launchd)?!=node||read(public,RECEIPT,LIMIT)?!=original||service_jobs::verify_bundle(public,bundle)?!=prepared{return Err(refused());}
    }Ok(receipt)
}
#[cfg(target_os="macos")]
pub(super) fn verify(public:&Directory,runtime:[u8;32],team:&str,uid:u32,gid:u32)->io::Result<()>{
    let bundle=Bundle::new(runtime,team,uid,gid)?;let path=std::path::Path::new("/Library/LaunchDaemons");
    let launchd=Directory::open(path,0,false)?;verify_at(public,&launchd,&bundle)?;
    let named=Directory::open(path,0,false)?;if !launchd.same_directory(&named)?{return Err(refused());}
    verify_at(public,&named,&bundle)?;let a=launchd.close();let b=named.close();a.and(b)
}
