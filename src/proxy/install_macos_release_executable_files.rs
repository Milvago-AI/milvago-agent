//! One Root-only successor executable, copied from the retained complete stage.
//! There is no service selection, process launch or partial-copy adoption here.
use super::*;

fn executable_object(file:&File)->Result<Metadata>{
    let m=protected_unix::acl_metadata(file)?;
    if !m.is_file()||m.uid()!=0||m.gid()!=0||m.mode()&0o7777!=0o500||m.nlink()!=1{return Err(refused());}Ok(m)
}
pub(in crate::proxy::policy::installation) struct Executable<'a>{
    namespace:Namespace<'a>,operation:String,root:File,metadata:Metadata,file:File,node:Metadata,name:String,part:Part,
}
impl<'a> Executable<'a>{
    pub(in crate::proxy::policy::installation) fn file(&self)->&File{&self.file}
    pub(in crate::proxy::policy::installation) fn prepare(input:&Tree<'a>,retry:bool,lease:&impl Fn()->Result<()>)->Result<Self>{
        lease()?;input.check()?;
        if input.namespace.name!="release-staging"||input.layout.entries[0].part!=Some(0){return Err(refused());}
        let namespace=Namespace::open(input.namespace.borrowed_installation()?,"release-executable",!retry,lease)?;
        let name=input.layout.entries[0].name.clone();let part=input.layout.parts[0];
        let root=if retry{open(&namespace.file,&input.operation,true)?}else{mkdir(&namespace.file,&input.operation,lease)?};
        object(&root,true)?;
        let file=if retry{open(&root,&name,false)?}else{
            let file=copy_file(&root,&name,part,&input.files[0],lease,&||input.check())?;
            // The copy is private and fully hashed before its owner may execute
            // it. A failure preserves the new entry; retry cannot adopt it.
            lease()?;input.check()?;named(&root,&name,&file,false)?;
            if unsafe{libc::fchmod(file.as_raw_fd(),0o500)}!=0{return Err(std::io::Error::last_os_error().into());}
            lease()?;hash_checked(&file,part,lease,executable_object)?;lease()?;sync(&file)?;lease()?;sync(&root)?;file
        };
        let node=executable_object(&file)?;let metadata=object(&root,true)?;
        let value=Self{namespace,operation:input.operation.clone(),root,metadata,file,node,name,part};
        value.revalidate(lease)?;input.check()?;Ok(value)
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()>{
        self.namespace.check()?;named(&self.namespace.file,&self.operation,&self.root,true)?;
        if identity(&self.metadata)!=identity(&object(&self.root,true)?){return Err(refused());}
        service_layout::inventory(&self.root,&[&self.name])?;
        let named=open(&self.root,&self.name,false)?;
        let result=(||->Result<()>{
            if identity(&self.node)!=identity(&executable_object(&self.file)?)||identity(&self.node)!=identity(&executable_object(&named)?){return Err(refused());}Ok(())
        })();result.and(close(named))
    }
    pub(in crate::proxy::policy::installation) fn revalidate(&self,lease:&impl Fn()->Result<()>)->Result<()>{
        lease()?;self.check()?;hash_checked(&self.file,self.part,lease,executable_object)?;self.check()?;lease()
    }
    pub(in crate::proxy::policy::installation) fn durable(&self,lease:&impl Fn()->Result<()>)->Result<()>{
        for file in [&self.file,&self.root,&self.namespace.file]{lease()?;self.check()?;sync(file)?;lease()?;self.check()?;}Ok(())
    }
    pub(in crate::proxy::policy::installation) fn witness(&self, format: WitnessFormat)->Result<[u8;32]>{
        self.check()?;
        if format == WitnessFormat::Volume {
            let device = self.namespace.metadata.dev();
            let nodes = (VolumeNode::capture(&self.metadata, device)?, VolumeNode::capture(&self.node, device)?, self.part);
            let result = super::super::super::super::digest(b"milvago.macos.release-executable.v2", &[
                self.operation.as_bytes(), &self.namespace.volume_scope()?, &serde_json::to_vec(&nodes)?,
            ]);
            self.check()?;
            return Ok(result);
        }
        Ok(super::super::super::super::digest(b"milvago.macos.release-executable.v1",&[
            self.operation.as_bytes(),&serde_json::to_vec(&(self.namespace.metadata.dev(),self.namespace.metadata.ino(),self.namespace.metadata.uid(),self.namespace.metadata.gid(),self.namespace.metadata.mode()))?,
            &serde_json::to_vec(&(identity(&self.metadata),identity(&self.node),self.part))?,
        ]))
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()>{close(self.file).and(close(self.root)).and(self.namespace.close())}
}
