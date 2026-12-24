//! Public deployment data only. Neither profiles nor MDM requests install trust.
use super::*;
use base64::{Engine as _,engine::general_purpose::STANDARD};
const PROFILE_LIMIT:usize=64*1024;
pub(in crate::proxy) struct Bundle{files:BTreeMap<String,Vec<u8>>,context:[u8;32],commitment:[u8;32]}
impl Bundle{
    pub(in crate::proxy) fn files(&self)->impl Iterator<Item=(&str,&[u8])>{self.files.iter().map(|(name,bytes)|(name.as_str(),bytes.as_slice()))}
    pub(in crate::proxy) fn context(&self)->[u8;32]{self.context}
    pub(in crate::proxy) fn commitment(&self)->[u8;32]{self.commitment}
}
fn constraints(hosts:&[String])->Vec<u8>{
    let subtrees=hosts.iter().flat_map(|host|der(0x30,&der(0x82,host.as_bytes()))).collect::<Vec<_>>();
    der(0x30,&der(0xa0,&subtrees))
}
pub(super) fn certificate(bytes:&[u8],hosts:&[String])->Result<(),Error>{
    if bytes.is_empty()||bytes.len()>CERTIFICATE_LIMIT{return Err(Error::Certificate);}
    ca_key(bytes)?;let(rest,cert)=X509Certificate::from_der(bytes).map_err(|_|Error::Certificate)?;
    if !rest.is_empty()||cert.subject()!=cert.issuer()||cert.version()!=X509Version::V3
        ||cert.validity().not_after.timestamp()-cert.validity().not_before.timestamp()>366*86400
        ||cert.signature_algorithm.algorithm.to_id_string()!="1.2.840.10045.4.3.2"||cert.signature_algorithm.parameters.is_some()
        ||cert.tbs_certificate.signature!=cert.signature_algorithm||cert.signature_value.unused_bits!=0{return Err(Error::Certificate);}
    let key=cert.public_key();
    if key.algorithm.algorithm.to_id_string()!="1.2.840.10045.2.1"
        ||key.algorithm.parameters.as_ref().and_then(|value|value.as_oid().ok()).is_none_or(|oid|oid.to_id_string()!="1.2.840.10045.3.1.7"){return Err(Error::Key);}
    let expected=[("2.5.29.19",true,der(0x30,&[1,1,255,2,1,0])),("2.5.29.15",true,vec![3,2,2,4]),
        ("2.5.29.37",false,der(0x30,&der(6,&[43,6,1,5,5,7,3,1]))),("2.5.29.30",true,constraints(hosts))];
    let mut seen=BTreeSet::new();
    for extension in cert.extensions(){
        let oid=extension.oid.to_id_string();if !seen.insert(oid.clone()){return Err(Error::Certificate);}
        if let Some((_,critical,value))=expected.iter().find(|(name,_,_)|*name==oid){
            if extension.critical!=*critical||extension.value!=value.as_slice(){return Err(Error::Certificate);}
        }else if extension.critical{return Err(Error::Certificate);}
    }
    if expected.iter().any(|(name,_,_)|!seen.contains(*name)){return Err(Error::Certificate);}
    // The dependency's optional verify feature is not enabled. Reuse the pinned
    // provider's public P-256 verifier on the real certificate TBS/signature.
    let provider=rustls::crypto::ring::default_provider();
    if !provider.signature_verification_algorithms.mapping.iter().any(|(scheme,algorithms)|*scheme==rustls::SignatureScheme::ECDSA_NISTP256_SHA256
        &&algorithms.iter().any(|algorithm|algorithm.verify_signature(key.subject_public_key.data.as_ref(),cert.tbs_certificate.as_ref(),cert.signature_value.data.as_ref()).is_ok())){return Err(Error::Certificate);}
    Ok(())
}
pub(in crate::proxy) fn context(material:&VerifiedImport,hosts:&[String],installation:&str,uid:u32)->Result<[u8;32],Error>{
    if !hex(installation)||uid==0||uid>i32::MAX as u32||hosts.is_empty()||hosts.len()>32||hosts.windows(2).any(|pair|pair[0]>=pair[1])
        ||material.hosts()!=hosts||!material.bound_to(installation,uid){return Err(Error::Binding);}
    Scope::new(hosts.iter().cloned()).map_err(|_|Error::Binding)?;
    let ca=material.public.get("local-ca.der").ok_or(Error::Source)?;certificate(ca,hosts)?;
    let encoded=serde_json::to_vec(hosts).map_err(|_|Error::Document)?;
    Ok(super::super::policy::digest(b"milvago.proxy.tls-profile.context.v1",&[installation.as_bytes(),&uid.to_be_bytes(),&material.commitment(),&encoded,ca.as_slice()]))
}
fn xml(body:&str)->Vec<u8>{format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<plist version=\"1.0\">{body}</plist>\n").into_bytes()}
#[derive(Serialize)]
struct Manifest<'a>{schema:u32,edition:&'static str,release:&'static str,installation:&'a str,service_uid:u32,hosts:&'a [String],certificate_sha256:String,
    profile_identifier:String,profile_uuid:uuid::Uuid,certificate_uuid:uuid::Uuid,install_command_uuid:uuid::Uuid,remove_command_uuid:uuid::Uuid,
    profile_sha256:String,install_command_sha256:String,remove_command_sha256:String,trust_state:&'static str,profile_scope:&'static str,certificate_constraints:&'static str}
fn random_ids()->Result<[uuid::Uuid;4],Error>{
    let mut ids=[uuid::Uuid::nil();4];let provider=rustls::crypto::ring::default_provider();
    for id in &mut ids{let mut bytes=[0;16];provider.secure_random.fill(&mut bytes).map_err(|_|Error::Key)?;bytes[6]=bytes[6]&15|64;bytes[8]=bytes[8]&63|128;*id=uuid::Uuid::from_bytes(bytes);}Ok(ids)
}
pub(in crate::proxy) fn prepare(material:&VerifiedImport,hosts:&[String],installation:&str,uid:u32)->Result<Bundle,Error>{
    let context=context(material,hosts,installation,uid)?;prepare_with(material,hosts,installation,uid,context,random_ids()?)
}
fn prepare_with(material:&VerifiedImport,hosts:&[String],installation:&str,uid:u32,context:[u8;32],ids:[uuid::Uuid;4])->Result<Bundle,Error>{
    if context!=self::context(material,hosts,installation,uid)?||ids.iter().any(|id|id.get_version_num()!=4||id.get_variant()!=uuid::Variant::RFC4122)
        ||ids.iter().collect::<BTreeSet<_>>().len()!=4{return Err(Error::Binding);}
    let ca=&material.public["local-ca.der"];let hash=digest_hex(ca);
    // Every component is fixed ASCII or validated hex. No request text enters XML.
    let identifier=format!("ai.milvago.{}.application-ca.i{}.{}.c{}.{}",crate::extension_update::EDITION,&installation[..32],&installation[32..],&hash[..32],&hash[32..]);
    let profile=xml(&format!("<dict><key>PayloadType</key><string>Configuration</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>{identifier}</string><key>PayloadUUID</key><string>{}</string><key>PayloadScope</key><string>System</string><key>PayloadRemovalDisallowed</key><false/><key>PayloadOrganization</key><string>Milvago</string><key>PayloadDisplayName</key><string>Milvago Application Proxy CA</string><key>PayloadContent</key><array><dict><key>PayloadType</key><string>com.apple.security.root</string><key>PayloadVersion</key><integer>1</integer><key>PayloadIdentifier</key><string>{identifier}.certificate</string><key>PayloadUUID</key><string>{}</string><key>PayloadDisplayName</key><string>Milvago Application Proxy CA</string><key>PayloadCertificateFileName</key><string>local-ca.der</string><key>PayloadContent</key><data>{}</data></dict></array></dict>",ids[0],ids[1],STANDARD.encode(ca)));
    let install=xml(&format!("<dict><key>CommandUUID</key><string>{}</string><key>Command</key><dict><key>RequestType</key><string>InstallProfile</string><key>Payload</key><data>{}</data></dict></dict>",ids[2],STANDARD.encode(&profile)));
    let remove=xml(&format!("<dict><key>CommandUUID</key><string>{}</string><key>Command</key><dict><key>RequestType</key><string>RemoveProfile</string><key>Identifier</key><string>{identifier}</string></dict></dict>",ids[3]));
    let manifest=Manifest{schema:1,edition:crate::extension_update::EDITION,release:env!("CARGO_PKG_VERSION"),installation,service_uid:uid,hosts,certificate_sha256:hash,
        profile_identifier:identifier,profile_uuid:ids[0],certificate_uuid:ids[1],install_command_uuid:ids[2],remove_command_uuid:ids[3],profile_sha256:digest_hex(&profile),install_command_sha256:digest_hex(&install),remove_command_sha256:digest_hex(&remove),trust_state:"not_observed",profile_scope:"System",certificate_constraints:"dns_subtrees_encoded"};
    let manifest=serde_json::to_vec(&manifest).map_err(|_|Error::Document)?;
    let files:BTreeMap<String,Vec<u8>>=BTreeMap::from([("local-ca.der".into(),ca.clone()),("ca.mobileconfig".into(),profile),("mdm-install.plist".into(),install),("mdm-remove.plist".into(),remove),("trust.json".into(),manifest)]);
    if files.values().any(|bytes|bytes.is_empty()||bytes.len()>PROFILE_LIMIT)||files.values().map(Vec::len).sum::<usize>()>128*1024{return Err(Error::Document);}
    let mut hashes=Vec::new();for(name,bytes)in &files{hashes.extend_from_slice(&super::super::policy::digest(b"milvago.proxy.tls-profile.file.v1",&[name.as_bytes(),bytes]));}
    let commitment=super::super::policy::digest(b"milvago.proxy.tls-profile.v1",&[&context,&hashes]);Ok(Bundle{files,context,commitment})
}
#[cfg(test)]
#[path="tls_profile_tests.rs"]
mod tests;
