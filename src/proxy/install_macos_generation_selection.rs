//! Durable identity of the selector, independent of its stage/final name.
use super::*;

pub(super) const RECEIPT:&str="generation.selection.json";
pub(super) const REPAIR:&str="generation.selection-repair.json";
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RepairOrigin{schema:u32,operation:uuid::Uuid,intent:[u8;32],published:[u8;32],head:FileWitness}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct RepairReceipt{origin:RepairOrigin,journal:FileWitness}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt{schema:u32,published:[u8;32],head:FileWitness,#[serde(default,skip_serializing_if="Option::is_none")]repair:Option<RepairReceipt>}

pub(super) struct ReceiptProof{record:Record,repair:Option<Record>}
impl ReceiptProof{
    fn open(scope:&RootDirectory,published:&Record,head:&Record)->Result<Self>{
        let record=scope.record_exact(RECEIPT,4096,0o600)?;let data:Receipt=canonical(&record)?;
        let repair=if data.repair.is_some(){Some(scope.record_exact(REPAIR,4096,0o600)?)}else{None};
        let value=Self{record,repair};value.check(scope,published,head)?;Ok(value)
    }
    fn check(&self,scope:&RootDirectory,published:&Record,head:&Record)->Result<()>{
        published.check_bytes(scope)?;self.record.check_bytes(scope)?;let data:Receipt=canonical(&self.record)?;
        if data.published!=published.witness()||data.head!=FileWitness::of(head){return Err(refused());}
        match (data.schema,&data.repair,&self.repair){
            (1,None,None)=>if scope.has_entry(REPAIR)?{return Err(refused());},
            (2,Some(repair),Some(journal))=>{
                journal.check_bytes(scope)?;
                if repair.journal!=FileWitness::of(journal)||serde_json::to_vec(&repair.origin)?!=journal.bytes(){return Err(refused());}
                check_repair_origin(&repair.origin,published,head)?;
            },
            _=>return Err(refused()),
        }Ok(())
    }
    pub(super) fn witness(&self)->[u8;32]{self.record.witness()}
    pub(super) fn repaired(&self)->bool{self.repair.is_some()}
    pub(super) fn records(&self)->impl Iterator<Item=&Record>{std::iter::once(&self.record).chain(self.repair.iter())}
    pub(super) fn close(self)->Result<()>{self.record.close().and(self.repair.map(Record::close).transpose().map(|_|()))}
}
fn check_repair_origin(origin:&RepairOrigin,published:&Record,head:&Record)->Result<()>{
    let publication:Published=canonical(published)?;
    if origin.schema!=1||!valid_uuid(origin.operation)||publication.schema!=2||origin.intent!=publication.intent
        ||origin.published!=published.witness()||origin.head!=FileWitness::of(head){return Err(refused());}Ok(())
}

pub(super) fn check_receipt(scope:&RootDirectory,published:&Record,head:&Record,receipt:&ReceiptProof)->Result<()>{
    receipt.check(scope,published,head)
}
pub(super) fn read_receipt(scope:&RootDirectory,published:&Record,head:&Record)->Result<Option<ReceiptProof>>{
    let data:Published=canonical(published)?;
    match data.schema{
        1=>{if scope.has_entry(RECEIPT)?||scope.has_entry(REPAIR)?{return Err(refused());}Ok(None)},
        2=>Ok(Some(ReceiptProof::open(scope,published,head)?)),
        _=>Err(refused()),
    }
}

pub(super) struct HeadSelection{head:Record,receipt:ReceiptProof}
impl HeadSelection{
    pub(super) fn reopen(root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8])->Result<Self>{
        published.check_bytes(scope)?;
        if canonical::<Published>(published)?.schema!=2{return Err(refused());}
        let head=root.record_exact(CURRENT_STAGE,LIMIT,0o600)?;
        let receipt=ReceiptProof::open(scope,published,&head)?;
        let value=Self{head,receipt};value.check(root,scope,published)?;
        if value.head.bytes()!=bytes{return Err(refused());}Ok(value)
    }
    pub(super) fn create(root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8],
        lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Self>{
        Self::create_after(root,scope,published,bytes,lease,pure,&||Ok(()))
    }
    pub(super) fn create_after(root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8],
        lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>,admit:&impl Fn()->Result<()>)->Result<Self>{
        admit()?;lease()?;published.check_bytes(scope)?;
        if canonical::<Published>(published)?.schema!=2||root.has_entry(CURRENT_STAGE)?||scope.has_entry(RECEIPT)?||scope.has_entry(REPAIR)?{return Err(refused());}
        let fresh=||{lease()?;published.check_bytes(scope)?;if scope.has_entry(REPAIR)?{return Err(refused());}pure()};
        let head=root.create_leased(CURRENT_STAGE,bytes,0o600,&|| {
            fresh()?;if scope.has_entry(RECEIPT)?{return Err(refused());}pure()
        })?;
        if head.bytes()!=bytes{return Err(refused());}head.durable(root)?;
        #[cfg(test)]fault(Fault::GenerationHeadCreated)?;
        admit()?;fresh()?;head.check_bytes(root)?;
        let expected=serde_json::to_vec(&Receipt{schema:1,published:published.witness(),head:FileWitness::of(&head),repair:None})?;
        let receipt=scope.create_leased(RECEIPT,&expected,0o600,&||{fresh()?;head.check_bytes(root)?;pure()})?;
        if receipt.bytes()!=expected{return Err(refused());}receipt.durable(scope)?;
        let value=Self{head,receipt:ReceiptProof{record:receipt,repair:None}};value.check(root,scope,published)?;lease()?;value.check(root,scope,published)?;pure()?;Ok(value)
    }
    pub(super) fn prepare(root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8],
        lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<Self>{
        lease()?;
        if root.has_entry(CURRENT_STAGE)?{
            let value=Self::reopen(root,scope,published,bytes)?;lease()?;value.check(root,scope,published)?;pure()?;Ok(value)
        }else{Self::create(root,scope,published,bytes,lease,pure)}
    }
    pub(super) fn check(&self,root:&RootDirectory,scope:&RootDirectory,published:&Record)->Result<()>{
        self.head.check_bytes(root)?;check_receipt(scope,published,&self.head,&self.receipt)
    }
    pub(super) fn head(&self)->&Record{&self.head}
    pub(super) fn receipt_witness(&self)->[u8;32]{self.receipt.witness()}
    pub(super) fn repaired(&self)->bool{self.receipt.repaired()}
    pub(super) fn make_durable(&self,root:&RootDirectory,scope:&RootDirectory,published:&Record,
        lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check(root,scope,published)?;
        self.head.durable(root)?;self.check(root,scope,published)?;pure()?;
        lease()?;self.check(root,scope,published)?;
        for record in self.receipt.records(){record.durable(scope)?;self.check(root,scope,published)?;pure()?;}Ok(())
    }
    pub(super) fn promote(&mut self,root:&RootDirectory,scope:&RootDirectory,published:&Record,
        lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        self.promote_after(root,scope,published,lease,pure,&||Ok(()))
    }
    pub(super) fn promote_after(&mut self,root:&RootDirectory,scope:&RootDirectory,published:&Record,
        lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>,admit:&impl Fn()->Result<()>)->Result<()>{
        self.check(root,scope,published)?;self.make_durable(root,scope,published,lease,pure)?;
        admit()?;lease()?;self.check(root,scope,published)?;
        if self.head.name!=CURRENT_STAGE||root.has_entry(CURRENT)?||root.has_entry(REQUEST)?{return Err(refused());}
        let before=FileWitness::of(&self.head);pure()?;
        #[cfg(target_os="macos")]
        let status=unsafe{libc::renameatx_np(root.file.as_raw_fd(),c".network-generation.current.pending".as_ptr(),root.file.as_raw_fd(),c"network-generation.current.json".as_ptr(),libc::RENAME_EXCL)};
        #[cfg(all(test,target_os="linux"))]
        let status=unsafe{libc::renameat2(root.file.as_raw_fd(),c".network-generation.current.pending".as_ptr(),root.file.as_raw_fd(),c"network-generation.current.json".as_ptr(),libc::RENAME_NOREPLACE)};
        #[cfg(not(any(target_os="macos",all(test,target_os="linux"))))]let status=-1;
        if status!=0{return Err(std::io::Error::last_os_error().into());}
        self.head.name=CURRENT;self.head.metadata=protected_unix::acl_metadata(&self.head.file)?;
        if FileWitness::of(&self.head)!=before{return Err(refused());}self.head.durable(root)?;
        self.check(root,scope,published)?;lease()?;self.check(root,scope,published)?;pure()
    }
    pub(super) fn close(self)->Result<()>{self.head.close().and(self.receipt.close())}
}

// Only the explicit administrative path may turn this captured, unselected
// file into a new selection proof. Ordinary publication never constructs it.
pub(super) struct RepairSelection{head:Record,journal:Option<Record>,origin:RepairOrigin,previous:Option<Record>}
impl RepairSelection{
    pub(super) fn capture(root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8],expected_previous:Option<[u8;32]>)->Result<Self>{
        if scope.has_entry(RECEIPT)?{return Err(refused());}
        let previous=if root.has_entry(CURRENT)?{
            let record=root.record_exact(CURRENT,LIMIT,0o600)?;
            if Some(record.witness())!=expected_previous{return Err(refused());}Some(record)
        }else{None};
        let head=root.record_exact(CURRENT_STAGE,LIMIT,0o600)?;
        if head.bytes()!=bytes{return Err(refused());}
        let journal=if scope.has_entry(REPAIR)?{Some(scope.record_exact(REPAIR,4096,0o600)?)}else{None};
        let origin=match &journal{Some(record)=>canonical(record)?,None=>RepairOrigin{schema:1,operation:uuid::Uuid::new_v4(),intent:canonical::<Published>(published)?.intent,published:published.witness(),head:FileWitness::of(&head)}};
        let value=Self{head,journal,origin,previous};value.check(root,scope,published,bytes)?;Ok(value)
    }
    pub(super) fn check(&self,root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8])->Result<()>{
        self.head.check_bytes(root)?;published.check_bytes(scope)?;
        if self.head.name!=CURRENT_STAGE||self.head.bytes()!=bytes||root.has_entry(CURRENT)?!=self.previous.is_some()||scope.has_entry(RECEIPT)?
            ||scope.has_entry(REPAIR)?!=self.journal.is_some(){return Err(refused());}
        if let Some(previous)=&self.previous{previous.check_bytes(root)?;}
        check_repair_origin(&self.origin,published,&self.head)?;
        if let Some(record)=&self.journal{record.check_bytes(scope)?;if record.bytes()!=serde_json::to_vec(&self.origin)?{return Err(refused());}}Ok(())
    }
    pub(super) fn make_durable(&self,root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8],lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check(root,scope,published,bytes)?;self.head.durable(root)?;
        if let Some(record)=&self.journal{record.durable(scope)?;}
        self.check(root,scope,published,bytes)?;pure()
    }
    pub(super) fn bind(self,root:&RootDirectory,scope:&RootDirectory,published:&Record,bytes:&[u8],lease:&impl Fn()->Result<()>,pure:&impl Fn()->Result<()>)->Result<HeadSelection>{
        lease()?;self.check(root,scope,published,bytes)?;
        let Self{head,journal,origin,previous}=self;
        let retained=||->Result<()>{
            lease()?;head.check_bytes(root)?;published.check_bytes(scope)?;
            if head.bytes()!=bytes||root.has_entry(CURRENT)?!=previous.is_some(){return Err(refused());}
            if let Some(record)=&previous{record.check_bytes(root)?;}
            check_repair_origin(&origin,published,&head)?;pure()
        };
        let unselected=||->Result<()>{retained()?;if scope.has_entry(RECEIPT)?{return Err(refused());}pure()};
        let expected=serde_json::to_vec(&origin)?;
        let journal=match journal{Some(record)=>record,None=>scope.create_leased(REPAIR,&expected,0o600,&unselected)?};
        if journal.bytes()!=expected{return Err(refused());}journal.durable(scope)?;unselected()?;journal.check_bytes(scope)?;
        #[cfg(test)]fault(Fault::GenerationRepairIntent)?;
        let expected=serde_json::to_vec(&Receipt{schema:2,published:published.witness(),head:FileWitness::of(&head),repair:Some(RepairReceipt{origin:origin.clone(),journal:FileWitness::of(&journal)})})?;
        let receipt=scope.create_leased(RECEIPT,&expected,0o600,&||{retained()?;journal.check_bytes(scope)?;pure()})?;
        if receipt.bytes()!=expected{return Err(refused());}receipt.durable(scope)?;
        let value=HeadSelection{head,receipt:ReceiptProof{record:receipt,repair:Some(journal)}};
        value.check(root,scope,published)?;lease()?;value.check(root,scope,published)?;pure()?;
        #[cfg(test)]fault(Fault::GenerationRepairReceipt)?;
        previous.map(Record::close).transpose()?;
        Ok(value)
    }
    pub(super) fn close(self)->Result<()>{self.head.close().and(self.journal.map(Record::close).transpose().map(|_|())).and(self.previous.map(Record::close).transpose().map(|_|()))}
}
