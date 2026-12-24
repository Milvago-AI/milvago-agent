//! Committed historical bytes only. This type cannot become a live TLS identity.
use super::*;
pub(in crate::proxy) struct Archive{
    ca:Vec<u8>,public:BTreeMap<String,Vec<u8>>,hosts:Vec<String>,upstreams:Vec<String>,commitment:[u8;32],configuration:String,installation:String,uid:u32,
}
impl Archive{
    pub(in crate::proxy) fn read(source:&Directory,installation:&str,uid:u32,expected:[u8;32])->Result<Self,Error>{
        Self::capture(|name,limit|source.read(name,limit,true).map_err(|_|Error::Source),installation,uid,expected)
    }
    pub(in crate::proxy) fn from_captured(public:BTreeMap<String,Vec<u8>>,keys:BTreeMap<String,Zeroizing<Vec<u8>>>,installation:&str,uid:u32,expected:[u8;32])->Result<Self,Error>{
        let value=Self::capture(|name,limit|{
            let bytes=if name.ends_with(".pk8"){keys.get(name).map(|value|value.as_slice())}else{public.get(name).map(|value|value.as_slice())}.ok_or(Error::Source)?;
            if bytes.len()>limit{return Err(Error::Source);}Ok(bytes.to_vec())
        },installation,uid,expected)?;
        if value.public.keys().collect::<BTreeSet<_>>()!=public.keys().collect::<BTreeSet<_>>()
            ||value.key_names().collect::<BTreeSet<_>>()!=keys.keys().cloned().collect::<BTreeSet<_>>(){return Err(Error::Document);}Ok(value)
    }
    fn capture(mut read:impl FnMut(&str,usize)->Result<Vec<u8>,Error>,installation:&str,uid:u32,expected:[u8;32])->Result<Self,Error>{
        if expected==[0;32]{return Err(Error::Binding);}
        let bytes=read("tls.json",DOCUMENT_LIMIT)?;
        let document=document(&bytes,installation,uid)?;
        let configuration=digest_hex(&bytes);
        let mut total=bytes.len();let mut public=BTreeMap::from([("tls.json".to_owned(),bytes)]);let mut keys=BTreeMap::new();
        let mut capture=|name:&str,limit:usize,hash:&str|->Result<Zeroizing<Vec<u8>>,Error>{
            let bytes=Zeroizing::new(read(name,limit)?);
            total=total.checked_add(bytes.len()).ok_or(Error::Source)?;
            if bytes.is_empty()||total>4*1024*1024||digest_hex(&bytes)!=hash{return Err(Error::Source);}Ok(bytes)
        };
        public.insert("local-ca.der".into(),capture("local-ca.der",CERTIFICATE_LIMIT,&document.local_ca_sha256)?.to_vec());
        for(index,hash)in document.upstream_roots.iter().enumerate(){let name=format!("upstream-{index}.der");public.insert(name.clone(),capture(&name,CERTIFICATE_LIMIT,hash)?.to_vec());}
        for(index,identity)in document.identities.iter().enumerate(){
            for(part,hash)in identity.chain_sha256.iter().enumerate(){let name=format!("leaf-{index}-{part}.der");public.insert(name.clone(),capture(&name,CERTIFICATE_LIMIT,hash)?.to_vec());}
            let name=format!("leaf-{index}.pk8");keys.insert(name.clone(),capture(&name,KEY_LIMIT,&identity.key_sha256)?);
        }
        let mut commitments=Vec::new();
        for(name,bytes)in &public{commitments.extend_from_slice(&super::super::policy::digest(b"milvago.proxy.tls-import.public.v1",&[name.as_bytes(),bytes]));}
        for(name,bytes)in &keys{commitments.extend_from_slice(&super::super::policy::digest(b"milvago.proxy.tls-import.private.v1",&[name.as_bytes(),bytes]));}
        let commitment=super::super::policy::digest(b"milvago.proxy.tls-import.v1",&[&commitments]);
        if commitment!=expected{return Err(Error::Binding);}
        // The expected commitment must come from the retained Root issuance
        // records. Matching bytes do not attest execution or authorize a flow.
        Ok(Self{ca:public.get("local-ca.der").ok_or(Error::Source)?.clone(),public,hosts:document.identities.into_iter().map(|identity|identity.host).collect(),
            upstreams:document.upstream_roots,commitment,configuration,installation:installation.into(),uid})
    }
    pub(in crate::proxy) fn ca(&self)->&[u8]{&self.ca}
    pub(in crate::proxy) fn hosts(&self)->&[String]{&self.hosts}
    pub(in crate::proxy) fn upstream_hashes(&self)->&[String]{&self.upstreams}
    pub(in crate::proxy) fn commitment(&self)->[u8;32]{self.commitment}
    pub(in crate::proxy) fn configuration_hash(&self)->&str{&self.configuration}
    pub(in crate::proxy) fn bound_to(&self,installation:&str,uid:u32)->bool{self.installation==installation&&self.uid==uid}
    pub(in crate::proxy) fn public_files(&self)->impl Iterator<Item=(&str,&[u8])>{self.public.iter().map(|(name,bytes)|(name.as_str(),bytes.as_slice()))}
    pub(in crate::proxy) fn key_names(&self)->impl Iterator<Item=String>{(0..self.hosts.len()).map(|index|format!("leaf-{index}.pk8"))}
    pub(in crate::proxy) fn earliest_leaf_expiry(&self)->Result<milvago_browser_agent::Timestamp,Error>{
        (0..self.hosts.len()).map(|index|{
            let bytes=self.public.get(&format!("leaf-{index}-0.der")).ok_or(Error::Source)?;
            let(rest,cert)=X509Certificate::from_der(bytes).map_err(|_|Error::Certificate)?;
            if !rest.is_empty(){return Err(Error::Certificate);}
            milvago_browser_agent::Timestamp::from_unix(cert.validity().not_after.timestamp(),0).ok_or(Error::Certificate)
        }).collect::<Result<Vec<_>,_>>()?.into_iter().min().ok_or(Error::Document)
    }
}

#[cfg(test)]
#[path="tls_renewal_tests.rs"]
mod tests;
