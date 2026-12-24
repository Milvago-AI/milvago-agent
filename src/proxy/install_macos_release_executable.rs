//! Bind one private executable generation to the complete admitted stage and
//! retained original quota. This preparation grants no launch authority.
use super::*;
use files::release_store::{Executable,Tree,WitnessFormat};
use release_transition::{Admission,Artifacts};
use serde::{Deserialize,Serialize};

pub(super) const RECEIPT:&str="release-transition.executable.json";
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:u32,operation:uuid::Uuid,admission:[u8;32],staged:[u8;32],handoff:[u8;32],executable:[u8;32]}
pub(super) fn check_historical(record: &Record, format: WitnessFormat, operation: uuid::Uuid, admission: [u8; 32], staged: [u8; 32], handoff: [u8; 32]) -> Result<()> {
    let value: Receipt = release_transition::canonical(record)?;
    if value.schema != format as u32 || value.operation != operation || value.admission != admission
        || value.staged != staged || value.handoff != handoff { return Err(refused()); }
    Ok(())
}

pub(super) struct Prepared<'a>{tree:Executable<'a>,record:Record,expected:Vec<u8>}
impl<'a> Prepared<'a>{
    pub(super) fn witness(&self)->[u8;32]{self.record.witness()}
    pub(super) fn file(&self)->&File{self.tree.file()}
    fn expected(source:&Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared,tree:&Executable<'_>)->Result<Vec<u8>>{
        handoff.check(source,admission,staged)?;
        let format=release_staging::witness_format(staged)?;
        Ok(serde_json::to_vec(&Receipt{schema:format as u32,operation:admission.operation(source)?,admission:admission.witness(source)?,staged:staged.witness(),
            handoff:handoff.witness(),executable:tree.witness(format)?})?)
    }
    pub(super) fn prepare(source:&'a Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared,input:&Tree<'a>,expected:&Artifacts,
        inspect:impl Fn(&Artifacts,&milvago_macos_artifact_identity::ReleaseLocation)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::prepare_mode(source,admission,staged,handoff,input,expected,inspect,guard,lease,false)
    }
    pub(super) fn reopen(source:&'a Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared,input:&Tree<'a>,expected:&Artifacts,
        inspect:impl Fn(&Artifacts,&milvago_macos_artifact_identity::ReleaseLocation)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>)->Result<Self>{
        Self::prepare_mode(source,admission,staged,handoff,input,expected,inspect,guard,lease,true)
    }
    fn prepare_mode(source:&'a Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared,input:&Tree<'a>,expected:&Artifacts,
        inspect:impl Fn(&Artifacts,&milvago_macos_artifact_identity::ReleaseLocation)->Result<()>,guard:&impl Fn()->Result<()>,lease:&impl Fn()->Result<()>,existing:bool)->Result<Self>{
        guard()?;lease()?;handoff.check(source,admission,staged)?;
        let retry=source.installation.has_entry(RECEIPT)?;
        if existing&&!retry{return Err(refused());}
        let original=if retry{Some(source.installation.record_exact(RECEIPT,4096,0o600)?)}else{None};
        let tree=Executable::prepare(input,retry,lease)?;
        let location=milvago_macos_artifact_identity::ReleaseLocation::new(&admission.operation(source)?.to_string(),
            milvago_macos_artifact_identity::ReleaseStage::Executable).map_err(|_|refused())?;
        let check=||->Result<()>{guard()?;lease()?;input.check()?;tree.revalidate(lease)?;handoff.check(source,admission,staged)?;lease()};
        check()?;inspect(expected,&location)?;check()?;
        let expected=Self::expected(source,admission,staged,handoff,&tree)?;
        if expected.len()>4096{return Err(refused());}
        tree.durable(lease)?;check()?;
        let record=match original{Some(record)=>record,None=>source.installation.create_leased(RECEIPT,&expected,0o600,&check)?};
        if record.bytes()!=expected{return Err(refused());}record.durable(&source.installation)?;
        check()?;record.check_bytes(&source.installation)?;
        // Keep the created proof through the last independent code observer.
        inspect(&admission.artifacts(source)?,&location)?;check()?;record.check_bytes(&source.installation)?;
        let value=Self{tree,record,expected};value.check(source,admission,staged,handoff,lease)?;Ok(value)
    }
    pub(super) fn check(&self,source:&Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.tree.revalidate(lease)?;self.held(source,admission,staged,handoff)?;lease()
    }
    pub(super) fn held(&self,source:&Source,admission:&Admission,staged:&Record,handoff:&release_handoff::Prepared)->Result<()>{
        self.tree.check()?;self.record.check_bytes(&source.installation)?;
        let value:Receipt=serde_json::from_slice(self.record.bytes())?;
        if serde_json::to_vec(&value)?!=self.record.bytes()||self.record.bytes()!=self.expected
            ||Self::expected(source,admission,staged,handoff,&self.tree)?!=self.expected{return Err(refused());}Ok(())
    }
    pub(super) fn close(self)->Result<()>{self.record.close().and(self.tree.close())}
}
