//! Installed, host-scoped identities. This never creates a CA, modifies trust,
//! or borrows the extension's loopback identity for interception.
#[cfg_attr(not(target_os = "macos"), allow(unused_imports))]
use super::{policy::VerifiedInputs,transport::{InboundIdentity,UpstreamTrust},custody::Scope};
use crate::protected_unix::Directory;
use serde::{Deserialize,Serialize};
use rustls::{RootCertStore,pki_types::{CertificateDer,PrivateKeyDer,PrivatePkcs8KeyDer,ServerName,UnixTime},client::{WebPkiServerVerifier,danger::ServerCertVerifier}};
use std::{collections::{BTreeSet,BTreeMap},sync::Arc};
use x509_parser::{prelude::*,extensions::GeneralName};
use zeroize::Zeroizing;

const DOCUMENT_LIMIT:usize=64*1024;
const CERTIFICATE_LIMIT:usize=16*1024;
const KEY_LIMIT:usize=16*1024;
#[derive(Debug,PartialEq,Eq)]
pub(super) enum Error{Source,Document,Binding,Certificate,Key,Trust}

#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Document{
    schema:u32,edition:String,release:String,service_uid:u32,installation:String,
    local_ca_sha256:String,upstream_roots:Vec<String>,identities:Vec<Identity>,
}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Identity{host:String,chain_sha256:Vec<String>,key_sha256:String}
#[path="tls_issuer.rs"]
pub(in crate::proxy) mod issuer;
#[path="tls_profile.rs"]
pub(in crate::proxy) mod profile;
#[path="tls_generation.rs"]
pub(in crate::proxy) mod generation;
#[path="tls_archive.rs"]
pub(in crate::proxy) mod archive;
#[path="tls_renewal_data.rs"]
pub(in crate::proxy) mod renewal_data;

pub(super) struct Material{pub(super) identity:InboundIdentity,pub(super) upstream:UpstreamTrust,digest:[u8;32]}
impl Material{pub(super) fn digest(&self)->[u8;32]{self.digest}}
#[cfg(test)]
pub(in crate::proxy) fn read_actual_generation_for_test(path:&std::path::Path,host:&str,installation:&str)->Result<Material,Error>{
    let uid=unsafe{libc::geteuid()};if uid==0||unsafe{libc::getuid()}!=uid{return Err(Error::Binding);}
    let base=Directory::open(path,0,false).map_err(|_|Error::Source)?;
    let material=generation::installed(&base,host,installation,uid)?;base.close().map_err(|_|Error::Source)?;Ok(material)
}
fn hex(value:&str)->bool{value.len()==64&&value.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))}
fn digest_hex(value:&[u8])->String{crate::sha256_hex(value)}
fn checked_certificate(read:&impl Fn(&str,usize)->Result<Vec<u8>,Error>,name:&str,expected:&str)->Result<CertificateDer<'static>,Error>{
    let bytes=read(name,CERTIFICATE_LIMIT)?;
    if bytes.is_empty()||digest_hex(&bytes)!=expected{return Err(Error::Certificate);}
    Ok(CertificateDer::from(bytes))
}
fn certificate_key(certificate:&X509Certificate<'_>)->Result<[u8;32],Error>{
    public_key_identity(certificate.public_key())
}
fn der(tag:u8,bytes:&[u8])->Vec<u8>{
    let mut encoded=vec![tag];
    if bytes.len()<128{encoded.push(bytes.len() as u8);}else{
        let length=bytes.len().to_be_bytes();let first=length.iter().position(|byte|*byte!=0).unwrap_or(length.len()-1);
        encoded.push(0x80|(length.len()-first) as u8);encoded.extend_from_slice(&length[first..]);
    }
    encoded.extend_from_slice(bytes);encoded
}
fn public_key_identity(key:&SubjectPublicKeyInfo<'_>)->Result<[u8;32],Error>{
    let bits=key.subject_public_key.data.as_ref();
    if key.subject_public_key.unused_bits!=0{return Err(Error::Certificate);}
    match key.algorithm.algorithm.to_id_string().as_str(){
        "1.2.840.113549.1.1.1"|"1.2.840.113549.1.1.10"=>{
            let(rest,rsa)=x509_parser::public_key::RSAPublicKey::from_der(bits).map_err(|_|Error::Certificate)?;
            let positive=|bytes:&[u8]|->Result<Vec<u8>,Error>{
                if bytes.is_empty()||bytes[0]&0x80!=0{return Err(Error::Certificate);}
                let first=bytes.iter().position(|byte|*byte!=0).ok_or(Error::Certificate)?;Ok(bytes[first..].to_vec())
            };
            if !rest.is_empty(){return Err(Error::Certificate);}
            let modulus=positive(rsa.modulus)?;let exponent=positive(rsa.exponent)?;
            let integer=|bytes:&[u8]|{let mut value=Vec::new();if bytes[0]&0x80!=0{value.push(0);}value.extend_from_slice(bytes);der(2,&value)};
            let canonical=der(0x30,&[integer(&modulus),integer(&exponent)].concat());
            // x509-parser's RSA sequence parser does not consume its inner
            // remainder. Exact re-encoding rejects extra fields and BER forms.
            if canonical!=bits{return Err(Error::Certificate);}
            Ok(super::policy::digest(b"milvago.proxy.tls-key.rsa.v1",&[&modulus,&exponent]))
        },
        "1.2.840.10045.2.1"=>{
            let curve=key.algorithm.parameters.as_ref().ok_or(Error::Certificate)?.as_oid().map_err(|_|Error::Certificate)?.to_id_string();
            let size=match curve.as_str(){"1.2.840.10045.3.1.7"=>65,"1.3.132.0.34"=>97,"1.3.132.0.35"=>133,_=>return Err(Error::Certificate)};
            // Only canonical uncompressed points have an unambiguous encoding
            // here. Unsupported forms are refused, never assumed distinct.
            if bits.len()!=size||bits[0]!=4{return Err(Error::Certificate);}
            Ok(super::policy::digest(b"milvago.proxy.tls-key.ec.v1",&[curve.as_bytes(),bits]))
        },
        "1.3.101.112" if bits.len()==32&&key.algorithm.parameters.is_none()=>Ok(super::policy::digest(b"milvago.proxy.tls-key.ed25519.v1",&[bits])),
        _=>Err(Error::Certificate),
    }
}
fn parsed_key(bytes:&[u8])->Result<[u8;32],Error>{
    let(rest,certificate)=X509Certificate::from_der(bytes).map_err(|_|Error::Certificate)?;
    if !rest.is_empty(){return Err(Error::Certificate);}certificate_key(&certificate)
}
fn ca_key(bytes:&[u8])->Result<[u8;32],Error>{
    let(rest,certificate)=X509Certificate::from_der(bytes).map_err(|_|Error::Certificate)?;
    if !rest.is_empty()||!certificate.validity().is_valid()
        ||!certificate.basic_constraints().map_err(|_|Error::Certificate)?.is_some_and(|value|value.value.ca)
        ||!certificate.key_usage().map_err(|_|Error::Certificate)?.is_some_and(|value|value.value.key_cert_sign()){
        return Err(Error::Certificate);
    }
    certificate_key(&certificate)
}
fn leaf(bytes:&[u8],host:&str)->Result<(),Error>{
    let(rest,certificate)=X509Certificate::from_der(bytes).map_err(|_|Error::Certificate)?;
    if !rest.is_empty()||!certificate.validity().is_valid(){return Err(Error::Certificate);}
    let mut seen=BTreeSet::new();
    if certificate.extensions().iter().any(|extension|!seen.insert(extension.oid.to_id_string())){return Err(Error::Certificate);}
    let names=certificate.subject_alternative_name().map_err(|_|Error::Certificate)?.ok_or(Error::Certificate)?;
    if !matches!(names.value.general_names.as_slice(),[GeneralName::DNSName(name)] if *name==host){return Err(Error::Certificate);}
    if certificate.basic_constraints().map_err(|_|Error::Certificate)?.is_some_and(|value|value.value.ca||value.value.path_len_constraint.is_some()){
        return Err(Error::Certificate);
    }
    let usage=certificate.key_usage().map_err(|_|Error::Certificate)?.ok_or(Error::Certificate)?;
    if !usage.value.digital_signature()||usage.value.key_cert_sign()||usage.value.crl_sign(){return Err(Error::Certificate);}
    let extended=certificate.extended_key_usage().map_err(|_|Error::Certificate)?.ok_or(Error::Certificate)?;
    if !extended.value.server_auth||extended.value.any||extended.value.client_auth||extended.value.code_signing
        ||extended.value.email_protection||extended.value.time_stamping||extended.value.ocsp_signing||!extended.value.other.is_empty(){return Err(Error::Certificate);}
    Ok(())
}
fn document(bytes:&[u8],installation:&str,uid:u32)->Result<Document,Error>{
    if uid==0||uid==u32::MAX||bytes.len()>DOCUMENT_LIMIT{return Err(Error::Binding);}
    let value:Document=serde_json::from_slice(bytes).map_err(|_|Error::Document)?;
    if value.schema!=1||value.edition!=crate::extension_update::EDITION||value.release!=env!("CARGO_PKG_VERSION")
        ||value.service_uid!=uid||value.installation!=installation||!hex(&value.installation){return Err(Error::Binding);}
    if !hex(&value.local_ca_sha256)||!(1..=256).contains(&value.upstream_roots.len())
        ||!(1..=32).contains(&value.identities.len()){return Err(Error::Document);}
    let mut roots=BTreeSet::new();
    if value.upstream_roots.iter().any(|hash|!hex(hash)||hash==&value.local_ca_sha256||!roots.insert(hash)){return Err(Error::Document);}
    let mut hosts=BTreeSet::new();let mut keys=BTreeSet::new();
    for identity in &value.identities{
        if Scope::new([identity.host.clone()]).is_err()||!hosts.insert(&identity.host)||!hex(&identity.key_sha256)
            ||!keys.insert(&identity.key_sha256)||!(1..=8).contains(&identity.chain_sha256.len()){
            return Err(Error::Document);
        }
        let mut chain=BTreeSet::new();
        if identity.chain_sha256.iter().any(|hash|!hex(hash)||!chain.insert(hash)){return Err(Error::Document);}
    }
    Ok(value)
}
fn load(root:&Directory,keys:&Directory,host:&str,installation:&str,uid:u32)->Result<Material,Error>{
    let bytes=root.read("tls.json",DOCUMENT_LIMIT,false).map_err(|_|Error::Source)?;
    load_from(&bytes,&|name,limit|root.read(name,limit,false).map_err(|_|Error::Source),
        &|name,limit|keys.read(name,limit,true).map_err(|_|Error::Source),host,installation,uid)
}
fn load_from(bytes:&[u8],certificates:&impl Fn(&str,usize)->Result<Vec<u8>,Error>,keys:&impl Fn(&str,usize)->Result<Vec<u8>,Error>,host:&str,installation:&str,uid:u32)->Result<Material,Error>{
    let configuration=document(bytes,installation,uid)?;
    let(index,selected)=configuration.identities.iter().enumerate().find(|(_,identity)|identity.host==host).ok_or(Error::Binding)?;
    let scope=Scope::new([host.to_owned()]).map_err(|_|Error::Binding)?;
    let ca=checked_certificate(certificates,"local-ca.der",&configuration.local_ca_sha256)?;
    let local_ca_key=ca_key(ca.as_ref())?;
    let mut roots=RootCertStore::empty();roots.add(ca.clone()).map_err(|_|Error::Certificate)?;
    let mut chain=Vec::new();let mut total=0usize;
    for (part,hash) in selected.chain_sha256.iter().enumerate(){
        let cert=checked_certificate(certificates,&format!("leaf-{index}-{part}.der"),hash)?;
        total=total.checked_add(cert.len()).ok_or(Error::Certificate)?;
        if total>64*1024{return Err(Error::Certificate);}chain.push(cert);
    }
    leaf(chain[0].as_ref(),host)?;
    let leaf_key=parsed_key(chain[0].as_ref())?;
    if leaf_key==local_ca_key{return Err(Error::Key);}
    for certificate in &chain[1..]{if ca_key(certificate.as_ref())?==leaf_key{return Err(Error::Key);}}
    // A server-config constructor checks the key pair, not the issuer chain or
    // expiration. Verify our imported identity with the same normal verifier
    // that an HTTPS client uses, including constraints and critical extensions.
    let verification_time=UnixTime::now();
    let verifier=WebPkiServerVerifier::builder_with_provider(Arc::new(roots),Arc::new(rustls::crypto::ring::default_provider()))
        .build().map_err(|_|Error::Certificate)?;
    let name=ServerName::try_from(host.to_owned()).map_err(|_|Error::Certificate)?;
    verifier.verify_server_cert(&chain[0],&chain[1..],&name,&[],verification_time).map_err(|_|Error::Certificate)?;
    let key=Zeroizing::new(keys(&format!("leaf-{index}.pk8"),KEY_LIMIT)?);
    if key.is_empty()||digest_hex(&key)!=selected.key_sha256{return Err(Error::Key);}
    let key=PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.to_vec()));
    let identity=InboundIdentity::new(&scope,host.to_owned(),chain.clone(),key).map_err(|_|Error::Key)?;
    let mut anchors=Vec::new();let mut upstream_roots=RootCertStore::empty();let mut total=0usize;
    for(index,hash)in configuration.upstream_roots.iter().enumerate(){
        let root=checked_certificate(certificates,&format!("upstream-{index}.der"),hash)?;
        total=total.checked_add(root.len()).ok_or(Error::Trust)?;
        let key=ca_key(root.as_ref()).map_err(|_|Error::Trust)?;
        if total>1024*1024||key==local_ca_key{return Err(Error::Trust);}
        if key==leaf_key{return Err(Error::Key);}
        upstream_roots.add(root.clone()).map_err(|_|Error::Trust)?;anchors.push(root);
    }
    let verifier=WebPkiServerVerifier::builder_with_provider(Arc::new(upstream_roots),Arc::new(rustls::crypto::ring::default_provider()))
        .build().map_err(|_|Error::Trust)?;
    // Distinct anchor keys alone do not separate a corporate chain containing
    // our local intermediate. Upstream must reject the complete local identity.

    // The counterpart can send the known local CA even if our presentation
    // omitted it. UnknownIssuer caused only by that omission is no separation.
    let mut verification_chain=chain[1..].to_vec();
    if !verification_chain.iter().any(|certificate|certificate.as_ref()==ca.as_ref()){verification_chain.push(ca);}
    let total=verification_chain.iter().try_fold(chain[0].len(),|size,certificate|size.checked_add(certificate.len())).ok_or(Error::Trust)?;
    if verification_chain.len()+1>9||total>80*1024{return Err(Error::Trust);}
    if verifier.verify_server_cert(&chain[0],&verification_chain,&name,&[],verification_time).is_ok(){return Err(Error::Trust);}
    let upstream=UpstreamTrust::new(anchors).map_err(|_|Error::Trust)?;
    Ok(Material{identity,upstream,digest:super::policy::digest(b"milvago.proxy.installed-tls.v1",&[&bytes,host.as_bytes(),&uid.to_be_bytes()])})
}

/// A complete bounded import, validated using exactly the bytes to be written.
/// Only declared per-host keys are read; known CA key reuse is refused. This is
/// not approval to install system trust or proof about undisclosed external CAs.
pub(in crate::proxy) struct VerifiedImport{
    public:BTreeMap<String,Vec<u8>>,keys:BTreeMap<String,Zeroizing<Vec<u8>>>,commitment:[u8;32],hosts:Vec<String>,installation:String,uid:u32,
}
impl VerifiedImport{
    pub(in crate::proxy) fn read(source:&Directory,installation:&str,uid:u32)->Result<Self,Error>{
        let bytes=source.read("tls.json",DOCUMENT_LIMIT,true).map_err(|_|Error::Source)?;
        let configuration=document(&bytes,installation,uid)?;
        let mut public=BTreeMap::from([("tls.json".into(),bytes)]);let mut keys=BTreeMap::new();let mut total=public["tls.json"].len();
        let mut read=|name:String,limit:usize|->Result<Vec<u8>,Error>{
            let value=source.read(&name,limit,true).map_err(|_|Error::Source)?;
            total=total.checked_add(value.len()).ok_or(Error::Source)?;
            if total>4*1024*1024{return Err(Error::Source);}Ok(value)
        };
        public.insert("local-ca.der".into(),read("local-ca.der".into(),CERTIFICATE_LIMIT)?);
        for index in 0..configuration.upstream_roots.len(){let name=format!("upstream-{index}.der");public.insert(name.clone(),read(name,CERTIFICATE_LIMIT)?);}
        for(index,identity)in configuration.identities.iter().enumerate(){
            for part in 0..identity.chain_sha256.len(){let name=format!("leaf-{index}-{part}.der");public.insert(name.clone(),read(name,CERTIFICATE_LIMIT)?);}
            let name=format!("leaf-{index}.pk8");keys.insert(name.clone(),Zeroizing::new(read(name,KEY_LIMIT)?));
        }
        Self::from_captured(public,keys,installation,uid)
    }
    fn from_captured(public:BTreeMap<String,Vec<u8>>,keys:BTreeMap<String,Zeroizing<Vec<u8>>>,installation:&str,uid:u32)->Result<Self,Error>{
        let configuration=document(public.get("tls.json").ok_or(Error::Document)?,installation,uid)?;
        let mut expected_public=BTreeSet::from(["tls.json".to_owned(),"local-ca.der".to_owned()]);let mut expected_keys=BTreeSet::new();
        for index in 0..configuration.upstream_roots.len(){expected_public.insert(format!("upstream-{index}.der"));}
        for(index,identity)in configuration.identities.iter().enumerate(){
            for part in 0..identity.chain_sha256.len(){expected_public.insert(format!("leaf-{index}-{part}.der"));}
            expected_keys.insert(format!("leaf-{index}.pk8"));
        }
        if public.keys().cloned().collect::<BTreeSet<_>>()!=expected_public||keys.keys().cloned().collect::<BTreeSet<_>>()!=expected_keys{return Err(Error::Document);}
        let mut total=0usize;
        for(name,bytes)in &public{
            if bytes.is_empty()||bytes.len()>(if name=="tls.json"{DOCUMENT_LIMIT}else{CERTIFICATE_LIMIT}){return Err(Error::Source);}
            total=total.checked_add(bytes.len()).ok_or(Error::Source)?;
        }
        for bytes in keys.values(){if bytes.is_empty()||bytes.len()>KEY_LIMIT{return Err(Error::Source);}total=total.checked_add(bytes.len()).ok_or(Error::Source)?;}
        if total>4*1024*1024{return Err(Error::Source);}
        // A leaf may reuse an intermediate disclosed only by another host's
        // chain. Check the whole captured import, rather than each path alone.
        let mut authorities=BTreeSet::new();
        for(name,bytes)in &public{
            if !name.ends_with(".der"){continue;}
            let(rest,certificate)=X509Certificate::from_der(bytes).map_err(|_|Error::Certificate)?;
            if !rest.is_empty(){return Err(Error::Certificate);}
            if certificate.basic_constraints().map_err(|_|Error::Certificate)?.is_some_and(|value|value.value.ca){authorities.insert(certificate_key(&certificate)?);}
        }
        for index in 0..configuration.identities.len(){if authorities.contains(&parsed_key(&public[&format!("leaf-{index}-0.der")])?){return Err(Error::Key);}}
        let lookup=|values:&BTreeMap<String,Vec<u8>>,name:&str,limit:usize|->Result<Vec<u8>,Error>{
            let bytes=values.get(name).ok_or(Error::Source)?;if bytes.len()>limit{return Err(Error::Source);}Ok(bytes.clone())
        };
        for identity in &configuration.identities{
            load_from(&public["tls.json"],&|name,limit|lookup(&public,name,limit),&|name,limit|{
                let key=keys.get(name).ok_or(Error::Source)?;if key.len()>limit{return Err(Error::Source);}Ok(key.to_vec())
            },&identity.host,installation,uid)?;
        }
        let mut commitments=Vec::new();
        for(name,bytes)in &public{commitments.extend_from_slice(&super::policy::digest(b"milvago.proxy.tls-import.public.v1",&[name.as_bytes(),bytes]));}
        for(name,bytes)in &keys{commitments.extend_from_slice(&super::policy::digest(b"milvago.proxy.tls-import.private.v1",&[name.as_bytes(),bytes]));}
        let commitment=super::policy::digest(b"milvago.proxy.tls-import.v1",&[&commitments]);
        let hosts=configuration.identities.iter().map(|identity|identity.host.clone()).collect();
        Ok(Self{public,keys,commitment,hosts,installation:installation.to_owned(),uid})
    }
    pub(in crate::proxy) fn public_files(&self)->impl Iterator<Item=(&str,&[u8])>{self.public.iter().map(|(name,bytes)|(name.as_str(),bytes.as_slice()))}
    pub(in crate::proxy) fn private_files(&self)->impl Iterator<Item=(&str,&[u8])>{self.keys.iter().map(|(name,bytes)|(name.as_str(),bytes.as_slice()))}
    pub(in crate::proxy) fn commitment(&self)->[u8;32]{self.commitment}
    pub(in crate::proxy) fn hosts(&self)->&[String]{&self.hosts}
    pub(in crate::proxy) fn bound_to(&self,installation:&str,uid:u32)->bool{self.installation==installation&&self.uid==uid}
    pub(in crate::proxy) fn expires_at(&self)->Result<milvago_browser_agent::Timestamp,Error>{
        let mut expires=None;
        for(name,bytes)in &self.public{if name.ends_with(".der"){
            let(rest,certificate)=X509Certificate::from_der(bytes).map_err(|_|Error::Certificate)?;
            if !rest.is_empty(){return Err(Error::Certificate);}
            let value=milvago_browser_agent::Timestamp::from_unix(certificate.validity().not_after.timestamp(),0).ok_or(Error::Certificate)?;
            expires=Some(expires.map_or(value,|old:milvago_browser_agent::Timestamp|old.min(value)));
        }}expires.ok_or(Error::Certificate)
    }
}
#[cfg(target_os="macos")]
pub(super) fn installed(host:&str,inputs:&VerifiedInputs)->Result<Material,Error>{
    let uid=unsafe{libc::geteuid()};
    if uid==0||uid==u32::MAX||unsafe{libc::getuid()}!=uid{return Err(Error::Binding);}
    super::runtime::installed().map_err(|_|Error::Binding)?;
    let base=Directory::open(&std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION),0,false).map_err(|_|Error::Source)?;
    inputs.remaining_at(std::time::Instant::now(),milvago_browser_agent::Timestamp::now()).map_err(|_|Error::Binding)?;
    let material=generation::installed(&base,host,&inputs.installation_digest().iter().map(|byte|format!("{byte:02x}")).collect::<String>(),uid)?;
    inputs.remaining_at(std::time::Instant::now(),milvago_browser_agent::Timestamp::now()).map_err(|_|Error::Binding)?;Ok(material)
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{json,Value};
    use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
    use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose,ExtendedKeyUsagePurpose,Issuer};
    struct Fixture{root:tempfile::TempDir,keys:tempfile::TempDir,doc:Value,ca_key:Vec<u8>}
    impl Fixture{
        fn new()->Self{
            let root=tempfile::tempdir().unwrap();let keys=tempfile::tempdir().unwrap();
            for p in [root.path(),keys.path()]{fs::set_permissions(p,fs::Permissions::from_mode(0o700)).unwrap();}
            let ca_key=KeyPair::generate().unwrap();let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();
            ca.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);ca.key_usages=vec![KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];
            let cert=ca.self_signed(&ca_key).unwrap();let serialized_ca_key=ca_key.serialize_der();let issuer=Issuer::new(ca.clone(),ca_key);
            let upstream=ca.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec();
            let key=KeyPair::generate().unwrap();let mut parameters=CertificateParams::new(vec!["example.com".into()]).unwrap();
            parameters.key_usages=vec![KeyUsagePurpose::DigitalSignature];parameters.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
            let leaf=parameters.signed_by(&key,&issuer).unwrap();
            let key=key.serialize_der();let ca=cert.der().to_vec();let leaf=leaf.der().to_vec();
            for(name,bytes)in[("local-ca.der",ca.as_slice()),("upstream-0.der",upstream.as_slice()),("leaf-0-0.der",leaf.as_slice())]{Self::write(root.path(),name,bytes);}
            Self::write(keys.path(),"leaf-0.pk8",&key);
            let doc=json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"service_uid":unsafe{libc::geteuid()},"installation":"11".repeat(32),
                "local_ca_sha256":digest_hex(&ca),"upstream_roots":[digest_hex(&upstream)],"identities":[{"host":"example.com","chain_sha256":[digest_hex(&leaf)],"key_sha256":digest_hex(&key)}]});
            let result=Self{root,keys,doc,ca_key:serialized_ca_key};result.save();result
        }
        fn write(path:&std::path::Path,name:&str,bytes:&[u8]){fs::write(path.join(name),bytes).unwrap();fs::set_permissions(path.join(name),fs::Permissions::from_mode(0o600)).unwrap();}
        fn save(&self){Self::write(self.root.path(),"tls.json",&serde_json::to_vec(&self.doc).unwrap());}
        fn load(&self,host:&str)->Result<Material,Error>{load(&Directory::fixture(self.root.path()).unwrap(),&Directory::fixture(self.keys.path()).unwrap(),host,&"11".repeat(32),unsafe{libc::geteuid()})}
    }
    #[test]fn proxy_tls_material_loads_a_real_scoped_identity_with_separate_upstream_trust(){
        let f=Fixture::new();let value=f.load("example.com").unwrap();assert_ne!(value.digest(),[0;32]);
        assert!(matches!(f.load("other.example.com"),Err(Error::Binding)));
    }
    fn import_fixture()->Fixture{
        let f=Fixture::new();fs::copy(f.keys.path().join("leaf-0.pk8"),f.root.path().join("leaf-0.pk8")).unwrap();f
    }
    #[test]fn proxy_tls_material_import_captures_the_exact_complete_validated_bytes(){
        let f=import_fixture();let value=VerifiedImport::read(&Directory::fixture(f.root.path()).unwrap(),&"11".repeat(32),unsafe{libc::geteuid()}).unwrap();
        assert_eq!(value.public_files().count(),4);assert_eq!(value.private_files().count(),1);assert_ne!(value.commitment(),[0;32]);
        for(name,bytes)in value.public_files().chain(value.private_files()){assert_eq!(fs::read(f.root.path().join(name)).unwrap(),bytes);}
        let before=value.commitment();fs::write(f.root.path().join("leaf-0.pk8"),b"changed").unwrap();
        assert_eq!(value.commitment(),before);assert!(VerifiedImport::read(&Directory::fixture(f.root.path()).unwrap(),&"11".repeat(32),unsafe{libc::geteuid()}).is_err());
        assert_eq!(value.private_files().next().unwrap().1,fs::read(f.keys.path().join("leaf-0.pk8")).unwrap());
    }
    #[test]fn proxy_tls_material_import_checks_every_identity_before_any_publication(){
        let mut f=import_fixture();let mut other=f.doc["identities"][0].clone();other["host"]=json!("other.example.com");other["key_sha256"]=json!("33".repeat(32));f.doc["identities"].as_array_mut().unwrap().push(other);f.save();
        fs::copy(f.root.path().join("leaf-0-0.der"),f.root.path().join("leaf-1-0.der")).unwrap();Fixture::write(f.root.path(),"leaf-1.pk8",b"invalid");
        assert!(f.load("example.com").is_ok());assert!(VerifiedImport::read(&Directory::fixture(f.root.path()).unwrap(),&"11".repeat(32),unsafe{libc::geteuid()}).is_err());
    }
    #[test]fn proxy_tls_material_import_refuses_missing_linked_public_or_oversized_keys(){
        for kind in 0..4{let f=import_fixture();let path=f.root.path().join("leaf-0.pk8");match kind{
            0=>fs::remove_file(&path).unwrap(),1=>{fs::remove_file(&path).unwrap();symlink(f.keys.path().join("leaf-0.pk8"),&path).unwrap();},
            2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),_=>fs::write(&path,vec![1;KEY_LIMIT+1]).unwrap(),
        }assert!(VerifiedImport::read(&Directory::fixture(f.root.path()).unwrap(),&"11".repeat(32),unsafe{libc::geteuid()}).is_err());}
    }
    #[test]fn proxy_tls_material_import_rejects_leaf_keys_reused_from_known_certificate_authorities(){
        let mut accepted=Vec::new();
        for reused in 0..3{
            let mut f=import_fixture();let local_key=KeyPair::try_from(f.ca_key.as_slice()).unwrap();
            let mut local=CertificateParams::new(Vec::<String>::new()).unwrap();local.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);local.key_usages=vec![KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];
            let local_issuer=Issuer::new(local,KeyPair::try_from(f.ca_key.as_slice()).unwrap());let other_key=KeyPair::generate().unwrap();
            let mut other=CertificateParams::new(Vec::<String>::new()).unwrap();other.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));other.key_usages=vec![KeyUsagePurpose::KeyCertSign];other.distinguished_name.push(rcgen::DnType::CommonName,"Scoped test issuer");
            let intermediate=other.signed_by(&other_key,&local_issuer).unwrap().der().to_vec();
            let key=if reused==0{local_key}else{KeyPair::try_from(other_key.serialize_der().as_slice()).unwrap()};
            if reused==1{let root=other.self_signed(&other_key).unwrap().der().to_vec();Fixture::write(f.root.path(),"upstream-0.der",&root);f.doc["upstream_roots"]=json!([digest_hex(&root)]);}
            let intermediate_issuer=Issuer::new(other,other_key);
            let mut parameters=CertificateParams::new(vec!["example.com".into()]).unwrap();parameters.key_usages=vec![KeyUsagePurpose::DigitalSignature];parameters.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
            let leaf=parameters.signed_by(&key,if reused==2{&intermediate_issuer}else{&local_issuer}).unwrap().der().to_vec();let key=key.serialize_der();
            Fixture::write(f.root.path(),"leaf-0-0.der",&leaf);Fixture::write(f.root.path(),"leaf-0.pk8",&key);Fixture::write(f.keys.path(),"leaf-0.pk8",&key);
            f.doc["identities"][0]["chain_sha256"]=json!([digest_hex(&leaf)]);f.doc["identities"][0]["key_sha256"]=json!(digest_hex(&key));
            if reused==2{Fixture::write(f.root.path(),"leaf-0-1.der",&intermediate);f.doc["identities"][0]["chain_sha256"]=json!([digest_hex(&leaf),digest_hex(&intermediate)]);}
            f.save();
            accepted.push((f.load("example.com").is_ok(),VerifiedImport::read(&Directory::fixture(f.root.path()).unwrap(),&"11".repeat(32),unsafe{libc::geteuid()}).is_ok()));
        }
        assert_eq!(accepted,vec![(false,false);3],"known local, upstream or intermediate CA keys accepted");
    }
    #[test]fn proxy_tls_material_import_checks_authorities_in_other_host_chains(){
        let mut f=import_fixture();let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);ca.key_usages=vec![KeyUsagePurpose::KeyCertSign,KeyUsagePurpose::CrlSign];
        let issuer=Issuer::new(ca,KeyPair::try_from(f.ca_key.as_slice()).unwrap());let intermediate_key=KeyPair::generate().unwrap();
        let mut intermediate=CertificateParams::new(Vec::<String>::new()).unwrap();intermediate.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));intermediate.key_usages=vec![KeyUsagePurpose::KeyCertSign];intermediate.distinguished_name.push(rcgen::DnType::CommonName,"Other host issuer");
        let intermediate_der=intermediate.signed_by(&intermediate_key,&issuer).unwrap().der().to_vec();
        let mut first=CertificateParams::new(vec!["example.com".into()]).unwrap();first.key_usages=vec![KeyUsagePurpose::DigitalSignature];first.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        let first=first.signed_by(&intermediate_key,&issuer).unwrap().der().to_vec();let first_key=intermediate_key.serialize_der();
        let mut second=CertificateParams::new(vec!["other.example.com".into()]).unwrap();second.key_usages=vec![KeyUsagePurpose::DigitalSignature];second.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        let second_key=KeyPair::generate().unwrap();let second=second.signed_by(&second_key,&Issuer::new(intermediate,intermediate_key)).unwrap().der().to_vec();let second_key=second_key.serialize_der();
        for(name,bytes)in [("leaf-0-0.der",first.as_slice()),("leaf-1-0.der",second.as_slice()),("leaf-1-1.der",intermediate_der.as_slice()),("leaf-0.pk8",first_key.as_slice()),("leaf-1.pk8",second_key.as_slice())]{Fixture::write(f.root.path(),name,bytes);}
        Fixture::write(f.keys.path(),"leaf-0.pk8",&first_key);
        f.doc["identities"]=json!([{"host":"example.com","chain_sha256":[digest_hex(&first)],"key_sha256":digest_hex(&first_key)},
            {"host":"other.example.com","chain_sha256":[digest_hex(&second),digest_hex(&intermediate_der)],"key_sha256":digest_hex(&second_key)}]);f.save();
        assert!(f.load("example.com").is_ok(),"positive control: other host's CA is outside this path");
        assert!(VerifiedImport::read(&Directory::fixture(f.root.path()).unwrap(),&"11".repeat(32),unsafe{libc::geteuid()}).is_err());
    }
    #[test]fn proxy_tls_material_key_identity_supported_algorithms_are_distinct_and_match_private_keys(){
        let mut identities=BTreeSet::new();
        for algorithm in [&rcgen::PKCS_ECDSA_P256_SHA256,&rcgen::PKCS_ECDSA_P384_SHA384,&rcgen::PKCS_ED25519]{
            let key=KeyPair::generate_for(algorithm).unwrap();let certificate=CertificateParams::new(Vec::<String>::new()).unwrap().self_signed(&key).unwrap();
            let bytes=rcgen::PublicKeyData::subject_public_key_info(&key);let(rest,spki)=SubjectPublicKeyInfo::from_der(&bytes).unwrap();assert!(rest.is_empty());
            let identity=public_key_identity(&spki).unwrap();assert_eq!(identity,parsed_key(certificate.der().as_ref()).unwrap());assert!(identities.insert(identity));
        }
    }
    #[test]fn proxy_tls_material_key_identity_rsa_sequence_is_closed_and_canonical(){
        fn spki(rsa:&[u8])->Vec<u8>{der(0x30,&[der(0x30,&[6,9,42,134,72,134,247,13,1,1,1,5,0]),der(3,&[vec![0],rsa.to_vec()].concat())].concat())}
        let canonical=der(0x30,&[der(2,&[0,128,1]),der(2,&[3])].concat());let bytes=spki(&canonical);let(_,key)=SubjectPublicKeyInfo::from_der(&bytes).unwrap();assert!(public_key_identity(&key).is_ok());
        for bad in [der(0x30,&[der(2,&[0,128,1]),der(2,&[3]),der(2,&[7])].concat()),der(0x30,&[der(2,&[0,0,128,1]),der(2,&[3])].concat()),[canonical,vec![0]].concat()]{
            let bytes=spki(&bad);let(_,key)=SubjectPublicKeyInfo::from_der(&bytes).unwrap();assert!(public_key_identity(&key).is_err());
        }
    }
    #[test]fn proxy_tls_material_binds_edition_release_installation_and_nonroot_service(){
        let mut f=Fixture::new();let original=f.doc.clone();
        for(key,value)in[("schema",json!(2)),("edition",json!("other")),("release",json!("0.0.0")),("service_uid",json!(0)),("installation",json!("22".repeat(32))) ]{
            f.doc=original.clone();f.doc[key]=value;f.save();assert!(f.load("example.com").is_err());
        }
    }
    #[test]fn proxy_tls_material_rejects_ambiguous_duplicate_unknown_and_unbounded_requirements(){
        let f=Fixture::new();let original=serde_json::to_vec(&f.doc).unwrap();
        for bytes in [b"null".to_vec(),b"{\"image\":\"synthetic\"}".to_vec(),[b"{\"schema\":1,".as_slice(),&original[1..]].concat(),vec![b' ';DOCUMENT_LIMIT+1]]{
            Fixture::write(f.root.path(),"tls.json",&bytes);assert!(f.load("example.com").is_err());
        }
        let mut f=Fixture::new();let original=f.doc.clone();
        for variant in 0..6{f.doc=original.clone();match variant{
            0=>f.doc["identities"]=json!([]),1=>f.doc["identities"]=json!(vec![original["identities"][0].clone();33]),
            2=>f.doc["identities"][0]["host"]=json!("*.example.com"),3=>f.doc["identities"][0]["key_sha256"]=json!("AA".repeat(32)),
            4=>f.doc["upstream_roots"]=json!(["11".repeat(32),"11".repeat(32)]),_=>f.doc["identities"][0]["chain_sha256"]=json!(["11".repeat(32),"11".repeat(32)]),
        }f.save();assert!(f.load("example.com").is_err());}
    }
    #[test]fn proxy_tls_material_refuses_substituted_certificates_keys_and_unrelated_ca(){
        for name in ["local-ca.der","leaf-0-0.der","upstream-0.der","leaf-0.pk8"]{
            let f=Fixture::new();let directory=if name.ends_with("pk8"){f.keys.path()}else{f.root.path()};Fixture::write(directory,name,b"synthetic image bytes");assert!(f.load("example.com").is_err());
        }
        let mut f=Fixture::new();let other=Fixture::new();let ca=fs::read(other.root.path().join("local-ca.der")).unwrap();Fixture::write(f.root.path(),"local-ca.der",&ca);f.doc["local_ca_sha256"]=json!(digest_hex(&ca));f.save();assert!(matches!(f.load("example.com"),Err(Error::Certificate)));
    }
    #[test]fn proxy_tls_material_upstream_cannot_trust_the_interception_ca_or_its_reencoded_public_key(){
        for same_der in [false,true]{
            let mut f=Fixture::new();
            let certificate=if same_der{fs::read(f.root.path().join("local-ca.der")).unwrap()}else{
                let key=KeyPair::try_from(f.ca_key.as_slice()).unwrap();let mut params=CertificateParams::new(Vec::<String>::new()).unwrap();
                params.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));params.key_usages=vec![KeyUsagePurpose::KeyCertSign];
                params.self_signed(&key).unwrap().der().to_vec()
            };
            Fixture::write(f.root.path(),"upstream-0.der",&certificate);f.doc["upstream_roots"]=json!([digest_hex(&certificate)]);f.save();
            assert!(f.load("example.com").is_err());
        }
    }
    #[test]fn proxy_tls_material_rejects_a_local_intermediate_chaining_to_an_upstream_corporate_root(){
        for include_local_in_chain in [false,true]{
        let mut f=Fixture::new();
        let mut corporate=CertificateParams::new(Vec::<String>::new()).unwrap();corporate.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);corporate.key_usages=vec![KeyUsagePurpose::KeyCertSign];corporate.distinguished_name.push(rcgen::DnType::CommonName,"Corporate test root");
        let corporate_key=KeyPair::generate().unwrap();let corporate_cert=corporate.self_signed(&corporate_key).unwrap();
        let mut local=CertificateParams::new(Vec::<String>::new()).unwrap();local.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));local.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let local_key=KeyPair::try_from(f.ca_key.as_slice()).unwrap();let local_cert=local.signed_by(&local_key,&Issuer::new(corporate,corporate_key)).unwrap();
        let local=local_cert.der().to_vec();let corporate=corporate_cert.der().to_vec();
        Fixture::write(f.root.path(),"local-ca.der",&local);Fixture::write(f.root.path(),"leaf-0-1.der",&local);Fixture::write(f.root.path(),"upstream-0.der",&corporate);
        f.doc["local_ca_sha256"]=json!(digest_hex(&local));if include_local_in_chain{f.doc["identities"][0]["chain_sha256"].as_array_mut().unwrap().push(json!(digest_hex(&local)));}f.doc["upstream_roots"]=json!([digest_hex(&corporate)]);f.save();
        assert!(matches!(f.load("example.com"),Err(Error::Trust)));
        }
    }
    #[test]fn proxy_tls_material_key_mismatch_fails_even_if_the_manifest_hash_is_updated(){
        let mut f=Fixture::new();let key=KeyPair::generate().unwrap().serialize_der();Fixture::write(f.keys.path(),"leaf-0.pk8",&key);f.doc["identities"][0]["key_sha256"]=json!(digest_hex(&key));f.save();assert!(matches!(f.load("example.com"),Err(Error::Key)));
    }
    #[test]fn proxy_tls_material_rejects_broad_expired_ca_or_wrong_purpose_leaves(){
        let key=KeyPair::generate().unwrap();
        for variant in 0..7{
            let names=match variant{0=>vec!["other.example.com".into()],1=>vec!["example.com".into(),"other.example.com".into()],2=>vec!["*.example.com".into()],_=>vec!["example.com".into()]};
            let mut params=CertificateParams::new(names).unwrap();params.key_usages=vec![KeyUsagePurpose::DigitalSignature];params.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
            match variant{
                3=>{params.not_before=::time::OffsetDateTime::now_utc()-::time::Duration::days(2);params.not_after=::time::OffsetDateTime::now_utc()-::time::Duration::days(1);},
                4=>{params.is_ca=IsCa::Ca(BasicConstraints::Unconstrained);params.key_usages.push(KeyUsagePurpose::KeyCertSign);},
                5=>params.extended_key_usages.push(ExtendedKeyUsagePurpose::ClientAuth),
                6=>params.key_usages.clear(),_=>{},
            }
            let certificate=params.self_signed(&key).unwrap();assert!(leaf(certificate.der().as_ref(),"example.com").is_err());
        }
    }
    #[test]fn proxy_tls_material_refuses_key_links_writable_keys_and_public_key_permissions(){
        for variant in 0..4{
            let f=Fixture::new();let path=f.keys.path().join("leaf-0.pk8");match variant{
                0=>{let old=f.keys.path().join("old");fs::rename(&path,&old).unwrap();symlink(old,&path).unwrap();},
                1=>fs::hard_link(&path,f.keys.path().join("alias")).unwrap(),
                2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),
                _=>fs::set_permissions(&path,fs::Permissions::from_mode(0o622)).unwrap(),
            }assert!(f.load("example.com").is_err());
        }
    }
}
