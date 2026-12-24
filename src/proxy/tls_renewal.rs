//! Prepare new leaf data under a retained original CA, without exporting its key.
use super::*;
pub(in crate::proxy) struct Renewed{material:VerifiedImport,context:[u8;32]}
impl Renewed{
    pub(in crate::proxy) fn material(&self)->&VerifiedImport{&self.material}
    pub(in crate::proxy) fn context(&self)->[u8;32]{self.context}
}
struct Checked{context:[u8;32],issuer:Issuer<'static,KeyPair>,before: ::time::OffsetDateTime,after: ::time::OffsetDateTime}
fn checked(archive:&crate::proxy::tls_material::archive::Archive,ca_private:&[u8],hosts:&[String],upstreams:&Upstreams,
    installation:&str,uid:u32,now:milvago_browser_agent::Timestamp)->Result<Checked,Error>{
    let context=context(hosts,upstreams,installation,uid)?;
    if !archive.bound_to(installation,uid)||hosts!=archive.hosts()||hosts.windows(2).any(|pair|pair[0]>=pair[1])
        ||upstreams.roots.iter().map(|root|digest_hex(root)).collect::<Vec<_>>()!=archive.upstream_hashes()
        ||ca_private.is_empty()||ca_private.len()>KEY_LIMIT{return Err(Error::Binding);}
    // This is current CA validation, not acceptance of the old leaves. The
    // original exact scope and CA constraints must survive every renewal.
    crate::proxy::tls_material::profile::certificate(archive.ca(),hosts)?;
    let(_,ca)=X509Certificate::from_der(archive.ca()).map_err(|_|Error::Certificate)?;
    let name=format!("Milvago {} Application Proxy",crate::extension_update::EDITION);
    let subject=der(0x30,&der(0x31,&der(0x30,&[der(6,&[85,4,3]),der(12,name.as_bytes())].concat())));
    if ca.subject().as_raw()!=subject{return Err(Error::Certificate);}
    let key=KeyPair::try_from(ca_private).map_err(|_|Error::Key)?;
    let spki=rcgen::PublicKeyData::subject_public_key_info(&key);
    let(rest,public_key)=SubjectPublicKeyInfo::from_der(&spki).map_err(|_|Error::Key)?;
    if !rest.is_empty()||public_key_identity(&public_key)?!=certificate_key(&ca)?{return Err(Error::Key);}
    let now=::time::OffsetDateTime::from_unix_timestamp(now.timestamp()).map_err(|_|Error::Certificate)?;
    let ca_before=::time::OffsetDateTime::from_unix_timestamp(ca.validity().not_before.timestamp()).map_err(|_|Error::Certificate)?;
    let ca_after=::time::OffsetDateTime::from_unix_timestamp(ca.validity().not_after.timestamp()).map_err(|_|Error::Certificate)?;
    if ca_after<=now.checked_add(::time::Duration::days(1)).ok_or(Error::Certificate)?{return Err(Error::Certificate);}
    let before=now.checked_sub(::time::Duration::minutes(5)).ok_or(Error::Certificate)?.max(ca_before);
    let after=now.checked_add(::time::Duration::days(30)).ok_or(Error::Certificate)?.min(ca_after);
    if before>=after{return Err(Error::Certificate);}
    let mut parameters=CertificateParams::new(Vec::<String>::new()).map_err(|_|Error::Certificate)?;
    parameters.distinguished_name=DistinguishedName::new();parameters.distinguished_name.push(DnType::CommonName,name);
    parameters.key_usages=vec![KeyUsagePurpose::KeyCertSign];
    let issuer=Issuer::new(parameters,key);
    Ok(Checked{context,issuer,before,after})
}
pub(in crate::proxy) fn validate(archive:&crate::proxy::tls_material::archive::Archive,ca_private:&[u8],hosts:&[String],upstreams:&Upstreams,
    installation:&str,uid:u32,now:milvago_browser_agent::Timestamp)->Result<milvago_browser_agent::Timestamp,Error>{
    let value=checked(archive,ca_private,hosts,upstreams,installation,uid,now)?;
    milvago_browser_agent::Timestamp::from_unix(value.after.unix_timestamp(),0).ok_or(Error::Certificate)
}
pub(in crate::proxy) fn prepare(archive:&crate::proxy::tls_material::archive::Archive,ca_private:&[u8],hosts:&[String],upstreams:&Upstreams,
    installation:&str,uid:u32,now:milvago_browser_agent::Timestamp)->Result<Renewed,Error>{
    let Checked{context,issuer,before,after}=checked(archive,ca_private,hosts,upstreams,installation,uid,now)?;
    let mut public=BTreeMap::from([("local-ca.der".into(),archive.ca().to_vec())]);let mut keys=BTreeMap::new();let mut identities=Vec::new();
    for(index,host)in hosts.iter().enumerate(){
        let mut parameters=CertificateParams::new(vec![host.clone()]).map_err(|_|Error::Certificate)?;
        parameters.distinguished_name=DistinguishedName::new();parameters.distinguished_name.push(DnType::CommonName,"Milvago Application Proxy");
        parameters.key_usages=vec![KeyUsagePurpose::DigitalSignature];parameters.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        parameters.not_before=before;parameters.not_after=after;
        let key=KeyPair::generate().map_err(|_|Error::Key)?;
        let leaf=parameters.signed_by(&key,&issuer).map_err(|_|Error::Certificate)?.der().to_vec();let key=Zeroizing::new(key.serialize_der());
        identities.push(Identity{host:host.clone(),chain_sha256:vec![digest_hex(&leaf)],key_sha256:digest_hex(&key)});
        public.insert(format!("leaf-{index}-0.der"),leaf);keys.insert(format!("leaf-{index}.pk8"),key);
    }
    for(index,root)in upstreams.roots.iter().enumerate(){public.insert(format!("upstream-{index}.der"),root.clone());}
    let document=Document{schema:1,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),service_uid:uid,installation:installation.into(),
        local_ca_sha256:digest_hex(archive.ca()),upstream_roots:archive.upstream_hashes().to_vec(),identities};
    public.insert("tls.json".into(),serde_json::to_vec(&document).map_err(|_|Error::Document)?);
    // The same live validator used for fresh import must accept every new leaf.
    let material=VerifiedImport::from_captured(public,keys,installation,uid)?;Ok(Renewed{material,context})
}
