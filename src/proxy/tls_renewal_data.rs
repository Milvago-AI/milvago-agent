//! Bounded private renewal data and public-only retired view. Neither is a
//! live input, activation receipt, path supplied by a caller or execution claim.
use super::*;
use base64::{Engine as _,engine::general_purpose::STANDARD};
use generation::Receipt;
pub(in crate::proxy) const LIMIT:usize=12*1024*1024;
#[derive(Serialize,Deserialize)]
#[serde(transparent)]
struct Secret(String);
impl Drop for Secret{fn drop(&mut self){use zeroize::Zeroize;self.0.zeroize();}}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Previous{receipt:Receipt,public:BTreeMap<String,String>}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub(in crate::proxy) struct Data{
    schema:u32,edition:String,release:String,installation:String,uid:u32,gid:u32,source:[u8;32],ca_sha256:String,
    material:[u8;32],public:BTreeMap<String,String>,private:BTreeMap<String,Secret>,previous:Previous,
}
#[derive(Clone)]
pub(in crate::proxy) struct PublicView{receipt:Receipt,public:BTreeMap<String,Vec<u8>>}
fn decode(public:&BTreeMap<String,String>,private:&BTreeMap<String,Secret>)->Result<(BTreeMap<String,Vec<u8>>,BTreeMap<String,Zeroizing<Vec<u8>>>),Error>{
    if public.len()>1+1+256+32*8||private.len()>32{return Err(Error::Source);}
    let mut total=0usize;
    let mut decoded_public=BTreeMap::new();let mut decoded_private=BTreeMap::new();
    for(name,text)in public{
        let limit=if name=="tls.json"{DOCUMENT_LIMIT}else{CERTIFICATE_LIMIT};
        if text.is_empty()||text.len()>limit.div_ceil(3)*4{return Err(Error::Source);}
        let bytes=STANDARD.decode(text).map_err(|_|Error::Document)?;
        total=total.checked_add(bytes.len()).ok_or(Error::Source)?;
        if bytes.is_empty()||bytes.len()>limit||total>4*1024*1024||STANDARD.encode(&bytes)!=*text{return Err(Error::Source);}decoded_public.insert(name.clone(),bytes);
    }
    for(name,text)in private{
        if text.0.is_empty()||text.0.len()>KEY_LIMIT.div_ceil(3)*4{return Err(Error::Source);}
        let bytes=Zeroizing::new(STANDARD.decode(&text.0).map_err(|_|Error::Document)?);
        total=total.checked_add(bytes.len()).ok_or(Error::Source)?;
        if bytes.is_empty()||bytes.len()>KEY_LIMIT||total>4*1024*1024||Zeroizing::new(STANDARD.encode(&*bytes)).as_str()!=text.0{return Err(Error::Source);}decoded_private.insert(name.clone(),bytes);
    }
    Ok((decoded_public,decoded_private))
}
impl PublicView{
    pub(in crate::proxy) fn from_archive(receipt:Receipt,archive:&archive::Archive,uid:u32,gid:u32)->Result<Self,Error>{
        Receipt::parse(&serde_json::to_vec(&receipt).map_err(|_|Error::Document)?,uid)?;
        if receipt.gid!=gid||receipt.material!=archive.commitment()||receipt.configuration_sha256!=archive.configuration_hash(){return Err(Error::Binding);}
        Ok(Self{receipt,public:archive.public_files().map(|(name,bytes)|(name.into(),bytes.to_vec())).collect()})
    }
    fn checked(receipt:Receipt,public:BTreeMap<String,Vec<u8>>,installation:&str,uid:u32,gid:u32,ca:&str)->Result<Self,Error>{
        Receipt::parse(&serde_json::to_vec(&receipt).map_err(|_|Error::Document)?,uid)?;
        let bytes=public.get("tls.json").ok_or(Error::Source)?;let document=document(bytes,installation,uid)?;
        if receipt.gid!=gid||digest_hex(bytes)!=receipt.configuration_sha256||document.local_ca_sha256!=ca{return Err(Error::Binding);}
        let mut expected=BTreeSet::from(["tls.json".to_owned(),"local-ca.der".to_owned()]);
        let mut check=|name:String,hash:&str|->Result<(),Error>{
            let value=public.get(&name).ok_or(Error::Source)?;
            if value.is_empty()||value.len()>CERTIFICATE_LIMIT||digest_hex(value)!=hash{return Err(Error::Source);}expected.insert(name);Ok(())
        };
        check("local-ca.der".into(),&document.local_ca_sha256)?;
        for(index,hash)in document.upstream_roots.iter().enumerate(){check(format!("upstream-{index}.der"),hash)?;}
        for(index,identity)in document.identities.iter().enumerate(){for(part,hash)in identity.chain_sha256.iter().enumerate(){check(format!("leaf-{index}-{part}.der"),hash)?;}}
        if expected!=public.keys().cloned().collect(){return Err(Error::Document);}Ok(Self{receipt,public})
    }
    pub(in crate::proxy) fn receipt(&self)->&Receipt{&self.receipt}
    pub(in crate::proxy) fn files(&self)->impl Iterator<Item=(&str,&[u8])>{self.public.iter().map(|(name,bytes)|(name.as_str(),bytes.as_slice()))}
    pub(in crate::proxy) fn key_names(&self,installation:&str,uid:u32)->Result<Vec<String>,Error>{
        let value=document(self.public.get("tls.json").ok_or(Error::Source)?,installation,uid)?;Ok((0..value.identities.len()).map(|index|format!("leaf-{index}.pk8")).collect())
    }
}
impl Data{
    pub(in crate::proxy) fn prepare(source:[u8;32],installation:&str,uid:u32,gid:u32,material:&VerifiedImport,previous:&PublicView)->Result<Self,Error>{
        if !material.bound_to(installation,uid)||gid==0||gid>i32::MAX as u32{return Err(Error::Binding);}
        let ca=material.public_files().find(|(name,_)|*name=="local-ca.der").ok_or(Error::Source)?.1;
        let value=Self{schema:1,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),installation:installation.into(),uid,gid,source,ca_sha256:digest_hex(ca),material:material.commitment(),
            public:material.public_files().map(|(name,bytes)|(name.into(),STANDARD.encode(bytes))).collect(),
            private:material.private_files().map(|(name,bytes)|(name.into(),Secret(STANDARD.encode(bytes)))).collect(),
            previous:Previous{receipt:previous.receipt.clone(),public:previous.files().map(|(name,bytes)|(name.into(),STANDARD.encode(bytes))).collect()}};
        value.check(source,installation,uid,gid,ca)?;value.encode()?;Ok(value)
    }
    pub(in crate::proxy) fn parse(bytes:&[u8],source:[u8;32],installation:&str,uid:u32,gid:u32,ca:&[u8])->Result<Self,Error>{
        if bytes.is_empty()||bytes.len()>LIMIT{return Err(Error::Document);}let value:Self=serde_json::from_slice(bytes).map_err(|_|Error::Document)?;
        if value.encode()?.as_slice()!=bytes{return Err(Error::Document);}value.check(source,installation,uid,gid,ca)?;Ok(value)
    }
    fn check(&self,source:[u8;32],installation:&str,uid:u32,gid:u32,ca:&[u8])->Result<(),Error>{
        if self.schema!=1||self.edition!=crate::extension_update::EDITION||self.release!=env!("CARGO_PKG_VERSION")||self.installation!=installation||self.uid!=uid||self.gid!=gid
            ||uid==0||uid>i32::MAX as u32||gid==0||gid>i32::MAX as u32||self.source!=source||self.ca_sha256!=digest_hex(ca){return Err(Error::Binding);}
        let archive=self.archive()?;
        if archive.ca()!=ca{return Err(Error::Binding);}
        let previous=self.previous()?;
        let current=document(archive.public_files().find(|(name,_)|*name=="tls.json").ok_or(Error::Source)?.1,installation,uid)?;
        let old=document(previous.public.get("tls.json").ok_or(Error::Source)?,installation,uid)?;
        if current.identities.iter().map(|identity|&identity.host).collect::<Vec<_>>()!=old.identities.iter().map(|identity|&identity.host).collect::<Vec<_>>()||current.upstream_roots!=old.upstream_roots{return Err(Error::Binding);}Ok(())
    }
    pub(in crate::proxy) fn encode(&self)->Result<Zeroizing<Vec<u8>>,Error>{let mut bytes=Zeroizing::new(Vec::new());serde_json::to_writer(&mut *bytes,self).map_err(|_|Error::Document)?;if bytes.len()>LIMIT{return Err(Error::Source);}Ok(bytes)}
    pub(in crate::proxy) fn digest(&self)->Result<String,Error>{Ok(digest_hex(&self.encode()?))}
    pub(in crate::proxy) fn archive(&self)->Result<archive::Archive,Error>{let(public,keys)=decode(&self.public,&self.private)?;archive::Archive::from_captured(public,keys,&self.installation,self.uid,self.material)}
    pub(in crate::proxy) fn live(&self)->Result<VerifiedImport,Error>{let(public,keys)=decode(&self.public,&self.private)?;VerifiedImport::from_captured(public,keys,&self.installation,self.uid)}
    pub(in crate::proxy) fn previous(&self)->Result<PublicView,Error>{let(public,_)=decode(&self.previous.public,&BTreeMap::new())?;PublicView::checked(self.previous.receipt.clone(),public,&self.installation,self.uid,self.gid,&self.ca_sha256)}
    pub(in crate::proxy) fn view(&self,receipt:Receipt)->Result<PublicView,Error>{if receipt.intent_sha256!=self.digest()?{return Err(Error::Binding);}PublicView::from_archive(receipt,&self.archive()?,self.uid,self.gid)}
    pub(in crate::proxy) fn material_commitment(&self)->[u8;32]{self.material}
    pub(in crate::proxy) fn matches(&self,material:&VerifiedImport,uid:u32,gid:u32)->bool{self.uid==uid&&self.gid==gid&&material.bound_to(&self.installation,uid)&&material.commitment()==self.material}
    #[cfg(test)]
    pub(in crate::proxy) fn canonical_for_test(value:serde_json::Value)->Result<Zeroizing<Vec<u8>>,Error>{
        let value:Self=serde_json::from_value(value).map_err(|_|Error::Document)?;value.encode()
    }
    #[cfg(test)]
    pub(in crate::proxy) fn with_leaf_expiry_for_test(&self,ca_private:&[u8],expires:milvago_browser_agent::Timestamp)->Result<Self,Error>{
        use rcgen::{CertificateParams,KeyPair,Issuer,DistinguishedName,DnType,KeyUsagePurpose,ExtendedKeyUsagePurpose};
        let(mut public,keys)=decode(&self.public,&self.private)?;let mut document=document(public.get("tls.json").ok_or(Error::Source)?,&self.installation,self.uid)?;
        let mut parameters=CertificateParams::new(Vec::<String>::new()).map_err(|_|Error::Certificate)?;parameters.distinguished_name=DistinguishedName::new();parameters.distinguished_name.push(DnType::CommonName,format!("Milvago {} Application Proxy",crate::extension_update::EDITION));parameters.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let issuer=Issuer::new(parameters,KeyPair::try_from(ca_private).map_err(|_|Error::Key)?);
        for(index,identity)in document.identities.iter_mut().enumerate(){
            let mut leaf=CertificateParams::new(vec![identity.host.clone()]).map_err(|_|Error::Certificate)?;leaf.key_usages=vec![KeyUsagePurpose::DigitalSignature];leaf.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];leaf.not_before=::time::OffsetDateTime::now_utc()-::time::Duration::minutes(5);leaf.not_after=::time::OffsetDateTime::from_unix_timestamp(expires.timestamp()).map_err(|_|Error::Certificate)?;
            let key=KeyPair::try_from(keys.get(&format!("leaf-{index}.pk8")).ok_or(Error::Key)?.as_slice()).map_err(|_|Error::Key)?;
            let leaf=leaf.signed_by(&key,&issuer).map_err(|_|Error::Certificate)?.der().to_vec();identity.chain_sha256=vec![digest_hex(&leaf)];public.insert(format!("leaf-{index}-0.der"),leaf);
        }
        public.insert("tls.json".into(),serde_json::to_vec(&document).map_err(|_|Error::Document)?);
        let material=VerifiedImport::from_captured(public,keys,&self.installation,self.uid)?;
        Self::prepare(self.source,&self.installation,self.uid,self.gid,&material,&self.previous()?)
    }
}
