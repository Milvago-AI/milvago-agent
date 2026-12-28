//! Closed Apple Installer payload shared by initial delivery and release import.
use super::*;
use files::release_store as store;
use sha2::{Digest, Sha256};
use std::os::unix::fs::{FileExt, MetadataExt};

#[derive(Clone)]
struct Entry { parent: Option<usize>, name: String, part: Option<usize>, maximum: u64 }
pub(in crate::proxy::policy::installation) struct Layout { entries: Vec<Entry>, expected: [Option<Part>; store::FILES] }
impl Layout {
    pub(in crate::proxy::policy::installation) fn new(expected: &Expected) -> Result<Self> {
        let mut entries = vec![Entry { parent: None, name: "binary-source".into(), part: None, maximum: 0 }];
        let mut signed = [None; store::FILES];
        for (i, binary) in expected.binaries.iter().enumerate() {
            entries.push(Entry { parent: Some(0), name: binary.name().into(), part: Some(i), maximum: 128*1024*1024 });
            signed[i] = Some(Part { bytes: binary.bytes(), sha256: *binary.sha256() });
        }
        for (parent, name, part, maximum) in [
            (None, "review-source", None, 0), (Some(3), "Milvago Review.app", None, 0),
            (Some(4), "Contents", None, 0), (Some(5), "MacOS", None, 0), (Some(5), "_CodeSignature", None, 0),
            (Some(5), "Info.plist", Some(2), 65536), (Some(6), "milvago-macos-review", Some(3), 128*1024*1024),
            (Some(6), "milvago-code-verifier", Some(4), 128*1024*1024), (Some(7), "CodeResources", Some(5), 2*1024*1024),
            (Some(5), "CodeResources", Some(6), 2*1024*1024),
            (None, "application-source", None, 0),
        ] { entries.push(Entry { parent, name: name.into(), part, maximum }); }
        for (i, (bytes, sha256)) in expected.review.executable_sizes().into_iter().zip(expected.review.executable_sha256()).enumerate() {
            signed[3+i] = Some(Part { bytes, sha256 });
        }
        let name = expected.application.source_path().file_name().and_then(|n| n.to_str()).ok_or_else(refused)?.to_owned();
        entries.push(Entry { parent: Some(13), name, part: None, maximum: 0 });
        for node in expected.application.nodes().map_err(|_| refused())? {
            entries.push(Entry { parent: Some(node.parent().map_or(14, |i| 15+i)), name: node.name().into(),
                part: node.file().map(|f| 7+f.index()), maximum: node.file().map(|f| f.maximum_bytes()).transpose().map_err(|_| refused())?.unwrap_or(0) });
        }
        for (i, (bytes, sha256)) in expected.application.executable_sizes().into_iter().zip(expected.application.executable_sha256()).enumerate() {
            signed[7+milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[i]] = Some(Part { bytes, sha256 });
        }
        if entries.len()!=15+milvago_macos_artifact_identity::APPLICATION_NODES { return Err(refused()); }
        Ok(Self { entries, expected: signed })
    }
    fn validate(&self, parts: Parts) -> Result<()> {
        let mut seen = [false;store::FILES]; let mut total=0; let mut application=0; let mut resources=0;
        for entry in &self.entries {
            if let Some(i)=entry.part {
                let part=parts[i];
                if seen[i] || part.bytes==0 || part.bytes>entry.maximum || part.sha256==[0;32]
                    || self.expected[i].is_some_and(|expected| expected!=part) { return Err(refused()); }
                seen[i]=true; total+=part.bytes;
                if i>=7 { application+=part.bytes; if milvago_macos_artifact_identity::APPLICATION_RESOURCES.contains(&(i-7)) { resources+=part.bytes; } }
            }
        }
        if seen.contains(&false) || total>5*128*1024*1024+4*1024*1024+65536 || application>128*1024*1024 || resources>16*1024*1024 { return Err(refused()); }
        Ok(())
    }
    #[cfg(test)]
    pub(in crate::proxy::policy::installation) fn fixture_entries(&self)->Vec<(Option<usize>,String,Option<usize>)> {
        self.entries.iter().map(|e|(e.parent,e.name.clone(),e.part)).collect()
    }
}

pub(in crate::proxy::policy::installation) struct Tree<'a> {
    base: &'a RootDirectory, closed_root: bool, layout: Layout,
    files: Vec<File>, identities: Vec<std::fs::Metadata>, parts: Parts,
    base_node: crate::macos_file_identity::PersistentIdentity,
    nodes: Vec<crate::macos_file_identity::PersistentIdentity>,
}
fn measure(file:&File, maximum:u64, lease:&impl Fn()->Result<()>)->Result<Part> {
    lease()?; let before=store::object(file,false)?;
    if before.len()==0 || before.len()>maximum { return Err(refused()); }
    let mut hash=Sha256::new(); let mut bytes=[0;65536]; let mut offset=0;
    while offset<before.len() {
        lease()?; let count=file.read_at(&mut bytes[..(before.len()-offset).min(65536)as usize],offset)?;
        lease()?; if count==0 { return Err(refused()); } hash.update(&bytes[..count]); offset+=count as u64;
    }
    let mut extra=[0];
    if file.read_at(&mut extra,offset)?!=0 || files::identity(&before)!=files::identity(&store::object(file,false)?) { return Err(refused()); }
    lease()?; Ok(Part { bytes: offset, sha256: hash.finalize().into() })
}
impl<'a> Tree<'a> {
    pub(in crate::proxy::policy::installation) fn open(base:&'a RootDirectory, layout:Layout, closed_root:bool, lease:&impl Fn()->Result<()>)->Result<Self> {
        base.check()?; store::object(&base.file,true)?;
        let mut files=Vec::with_capacity(layout.entries.len()); let mut identities=Vec::with_capacity(layout.entries.len());
        let mut parts=[Part { bytes:0,sha256:[0;32] };store::FILES];
        for entry in &layout.entries {
            lease()?; let parent=entry.parent.map_or(&base.file,|i|&files[i]);
            let file=store::open(parent,&entry.name,entry.part.is_none())?;
            identities.push(store::object(&file,entry.part.is_none())?);
            if let Some(i)=entry.part { parts[i]=measure(&file,entry.maximum,lease)?; }
            files.push(file);
        }
        layout.validate(parts)?;
        let base_node=crate::macos_file_identity::PersistentIdentity::of_file(&base.file)?;
        let nodes=files.iter().map(crate::macos_file_identity::PersistentIdentity::of_file).collect::<std::io::Result<Vec<_>>>()?;
        let tree=Self { base,closed_root,layout,files,identities,parts,base_node,nodes }; tree.revalidate(lease)?; Ok(tree)
    }
    pub(in crate::proxy::policy::installation) fn check(&self)->Result<()> {
        self.base.check()?; let device=store::object(&self.base.file,true)?.dev();
        for (i,entry) in self.layout.entries.iter().enumerate() {
            let parent=entry.parent.map_or(&self.base.file,|p|&self.files[p]);
            let current=store::object(&self.files[i],entry.part.is_none())?;
            if files::identity(&current)!=files::identity(&self.identities[i]) || current.dev()!=device { return Err(refused()); }
            // The held object supplies the ACL check. The no-follow named
            // descriptor must identify that same, unchanged object; checking
            // its ACL again would repeat the same kernel query for every guard.
            let named=store::open(parent,&entry.name,entry.part.is_none())?;
            let checked=(||->Result<()> {
                if files::identity(&named.metadata()?)!=files::identity(&current)
                    ||files::identity(&self.files[i].metadata()?)!=files::identity(&current){return Err(refused());}
                Ok(())
            })();
            checked.and(files::close(named))?;
        }
        for parent in std::iter::once(None).chain(self.layout.entries.iter().enumerate().filter_map(|(i,e)|e.part.is_none().then_some(Some(i)))) {
            if parent.is_none() && !self.closed_root { continue; }
            let names=self.layout.entries.iter().filter(|e|e.parent==parent).map(|e|e.name.as_str()).collect::<Vec<_>>();
            files::service_layout::inventory(parent.map_or(&self.base.file,|i|&self.files[i]),&names)?;
        }
        Ok(())
    }
    pub(in crate::proxy::policy::installation) fn revalidate(&self,lease:&impl Fn()->Result<()>)->Result<()> {
        lease()?; self.check()?;
        for (i,entry) in self.layout.entries.iter().enumerate() {
            if let Some(part)=entry.part { store::hash(&self.files[i],self.parts[part],lease)?; }
        }
        self.check()?; lease()
    }
    pub(in crate::proxy::policy::installation) fn parts(&self)->Parts { self.parts }
    pub(in crate::proxy::policy::installation) fn copy_to<'b>(&self,base:&'b RootDirectory,lease:&impl Fn()->Result<()>)->Result<Tree<'b>> {
        self.revalidate(lease)?; base.check()?; store::object(&base.file,true)?;
        for name in ["binary-source","review-source","application-source"] { if base.has_entry(name)? { return Err(refused()); } }
        let mut output=Vec::with_capacity(self.layout.entries.len());
        for (i,entry) in self.layout.entries.iter().enumerate() {
            lease()?; self.check()?; base.check()?;
            let parent=entry.parent.map_or(&base.file,|p|&output[p]);
            let file=if let Some(part)=entry.part {
                store::copy_file(parent,&entry.name,self.parts[part],&self.files[i],lease,&||self.check())?
            } else { store::mkdir(parent,&entry.name,lease)? };
            output.push(file);
        }
        for file in output.iter().rev() { lease()?; files::sync(file)?; }
        lease()?; files::sync(&base.file)?; self.revalidate(lease)?;
        let identities=output.iter().zip(&self.layout.entries).map(|(f,e)|store::object(f,e.part.is_none())).collect::<Result<Vec<_>>>()?;
        let base_node=crate::macos_file_identity::PersistentIdentity::of_file(&base.file)?;
        let nodes=output.iter().map(crate::macos_file_identity::PersistentIdentity::of_file).collect::<std::io::Result<Vec<_>>>()?;
        let result=Tree { base,closed_root:false,layout:Layout { entries:self.layout.entries.clone(),expected:self.layout.expected },files:output,identities,parts:self.parts,base_node,nodes };
        result.revalidate(lease)?; Ok(result)
    }
    pub(in crate::proxy::policy::installation) fn witness(&self)->Result<[u8;32]> {
        self.check()?;
        Ok(crate::proxy::policy::digest(b"milvago.macos.initial-package-tree.v2",&[
            &serde_json::to_vec(&self.base_node)?,
            &serde_json::to_vec(&self.nodes)?,&serde_json::to_vec(&self.parts.to_vec())?]))
    }
    pub(in crate::proxy::policy::installation) fn close(self)->Result<()> {
        let mut result=Ok(()); for file in self.files { result=result.and(files::close(file)); } result
    }
}


// Feed the same bounded packet importer as the administrative input path.
// Keep all original descriptors through EOF, including both parent directories.
pub(in crate::proxy::policy::installation) struct PayloadReader<'a> {
    package: &'a Package,
    tree: Tree<'a>,
    header: std::io::Cursor<Vec<u8>>,
    indices: [usize; store::FILES],
    part: usize,
    offset: u64,
}

impl<'a> PayloadReader<'a> {
    pub(super) fn new(package: &'a Package, tree: Tree<'a>, operation: uuid::Uuid) -> Result<Self> {
        use super::super::super::release_packet::{HEADER_BYTES, MAGIC};
        if operation.is_nil() || operation == uuid::Uuid::max() {
            return Err(refused());
        }
        let mut header = Vec::with_capacity(HEADER_BYTES);
        header.extend_from_slice(MAGIC);
        header.extend_from_slice(operation.as_bytes());
        header.extend_from_slice(&(store::FILES as u32).to_be_bytes());
        header.extend_from_slice(&[0; 4]);
        let mut indices = [usize::MAX; store::FILES];
        for (node, entry) in tree.layout.entries.iter().enumerate() {
            if let Some(part) = entry.part {
                indices[part] = node;
            }
        }
        for part in tree.parts() {
            header.extend_from_slice(&part.bytes.to_be_bytes());
            header.extend_from_slice(&part.sha256);
        }
        if indices.contains(&usize::MAX) || header.len() != HEADER_BYTES {
            return Err(refused());
        }
        Ok(Self {
            package,
            tree,
            header: std::io::Cursor::new(header),
            indices,
            part: 0,
            offset: 0,
        })
    }
}

impl super::super::super::release_packet::Reader for PayloadReader<'_> {
    fn retained_installer_payload(&self) -> bool {
        true
    }

    fn read(&mut self, output: &mut [u8]) -> Result<usize> {
        use std::io::Read;
        if output.is_empty() || output.len() > 65536 {
            return Err(refused());
        }
        let count = self.header.read(output)?;
        if count != 0 {
            return Ok(count);
        }
        if self.part == self.indices.len() {
            self.tree.check()?;
            self.package.check()?;
            return Ok(0);
        }
        let node = self.indices[self.part];
        let file = &self.tree.files[node];
        let expected = self.tree.parts[self.part].bytes;
        let capacity = output.len().min((expected - self.offset) as usize);
        let count = file.read_at(&mut output[..capacity], self.offset)?;
        if count == 0 {
            return Err(refused());
        }
        self.offset += count as u64;
        if self.offset == expected {
            if files::identity(&file.metadata()?) != files::identity(&self.tree.identities[node]) {
                return Err(refused());
            }
            self.part += 1;
            self.offset = 0;
        }
        Ok(count)
    }

    fn close(self) -> Result<()> {
        let checked = self.package.check().and_then(|_| self.tree.check());
        checked.and(self.tree.close())
    }
}
