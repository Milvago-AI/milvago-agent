use super::*;
use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose,ExtendedKeyUsagePurpose,Issuer,DistinguishedName,DnType};
use base64::{Engine as _,engine::general_purpose::STANDARD};
struct Fixture{root:tempfile::TempDir,prepared:issuer::Prepared,upstreams:issuer::Upstreams,uid:u32}
impl Fixture{
    fn new()->Self{
        let uid=unsafe{libc::geteuid()};assert_ne!(uid,0);
        let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
        let mut parameters=CertificateParams::new(Vec::<String>::new()).unwrap();parameters.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));parameters.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let certificate=parameters.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec();
        let request=serde_json::to_vec(&serde_json::json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"installation":"11".repeat(32),"roots":[STANDARD.encode(&certificate)]})).unwrap();
        let upstreams=issuer::Upstreams::from_request(&request,&"11".repeat(32)).unwrap();
        let prepared=issuer::prepare(&Self::hosts(),&upstreams,&"11".repeat(32),uid,milvago_browser_agent::Timestamp::now()).unwrap();
        let value=Self{root,prepared,upstreams,uid};value.write_material(value.prepared.material());value
    }
    fn hosts()->Vec<String>{vec!["a.example.com".into(),"b.example.com".into()]}
    fn write(&self,name:&str,bytes:&[u8]){fs::write(self.root.path().join(name),bytes).unwrap();fs::set_permissions(self.root.path().join(name),fs::Permissions::from_mode(0o600)).unwrap();}
    fn write_material(&self,value:&VerifiedImport){for(name,bytes)in value.public_files().chain(value.private_files()){self.write(name,bytes);}}
    fn directory(&self)->Directory{Directory::fixture(self.root.path()).unwrap()}
    fn archive(&self)->Result<Archive,Error>{Archive::read(&self.directory(),&"11".repeat(32),self.uid,self.prepared.material().commitment())}
    fn renew(&self,archive:&Archive)->Result<issuer::renewal::Renewed,Error>{issuer::renewal::prepare(archive,self.prepared.ca_private(),&Self::hosts(),&self.upstreams,&"11".repeat(32),self.uid,milvago_browser_agent::Timestamp::now())}
    fn expired_archive(&self)->Archive{
        let mut parameters=CertificateParams::new(Vec::<String>::new()).unwrap();parameters.distinguished_name=DistinguishedName::new();parameters.distinguished_name.push(DnType::CommonName,format!("Milvago {} Application Proxy",crate::extension_update::EDITION));parameters.key_usages=vec![KeyUsagePurpose::KeyCertSign];
        let issuer=Issuer::new(parameters,KeyPair::try_from(self.prepared.ca_private()).unwrap());
        let mut public=self.prepared.material().public_files().map(|(name,bytes)|(name.to_owned(),bytes.to_vec())).collect::<BTreeMap<_,_>>();
        let keys=self.prepared.material().private_files().map(|(name,bytes)|(name.to_owned(),Zeroizing::new(bytes.to_vec()))).collect::<BTreeMap<_,_>>();
        let mut document:Document=serde_json::from_slice(&public["tls.json"]).unwrap();
        for(index,host)in Self::hosts().iter().enumerate(){
            let mut parameters=CertificateParams::new(vec![host.clone()]).unwrap();parameters.key_usages=vec![KeyUsagePurpose::DigitalSignature];parameters.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
            parameters.not_before=::time::OffsetDateTime::now_utc()-::time::Duration::days(2);parameters.not_after=::time::OffsetDateTime::now_utc()-::time::Duration::days(1);
            let leaf=parameters.signed_by(&KeyPair::try_from(keys[&format!("leaf-{index}.pk8")].as_slice()).unwrap(),&issuer).unwrap().der().to_vec();
            document.identities[index].chain_sha256=vec![digest_hex(&leaf)];public.insert(format!("leaf-{index}-0.der"),leaf);
        }
        public.insert("tls.json".into(),serde_json::to_vec(&document).unwrap());
        let mut values=Vec::new();for(name,bytes)in &public{values.extend_from_slice(&crate::proxy::policy::digest(b"milvago.proxy.tls-import.public.v1",&[name.as_bytes(),bytes]));}for(name,bytes)in &keys{values.extend_from_slice(&crate::proxy::policy::digest(b"milvago.proxy.tls-import.private.v1",&[name.as_bytes(),bytes]));}
        let expected=crate::proxy::policy::digest(b"milvago.proxy.tls-import.v1",&[&values]);
        for(name,bytes)in &public{self.write(name,bytes);}for(name,bytes)in &keys{self.write(name,bytes);}
        assert!(VerifiedImport::read(&self.directory(),&"11".repeat(32),self.uid).is_err());
        Archive::read(&self.directory(),&"11".repeat(32),self.uid,expected).unwrap()
    }
}
#[test]fn proxy_tls_renewal_archive_exact_commitment_matches_actual_fresh_import(){let f=Fixture::new();let a=f.archive().unwrap();assert_eq!(a.commitment(),f.prepared.material().commitment());assert_eq!(a.ca(),f.prepared.ca());assert_eq!(a.hosts(),Fixture::hosts());assert_eq!(a.configuration_hash(),digest_hex(&fs::read(f.root.path().join("tls.json")).unwrap()));}
#[test]fn proxy_tls_renewal_archive_rejects_changed_old_certificates_keys_and_documents(){for name in ["tls.json","local-ca.der","upstream-0.der","leaf-0-0.der","leaf-1.pk8"]{let f=Fixture::new();f.write(name,b"\x89PNG\r\n");assert!(f.archive().is_err());}}
#[test]fn proxy_tls_renewal_archive_rejects_wrong_commitment_installation_and_account(){let f=Fixture::new();assert!(Archive::read(&f.directory(),&"11".repeat(32),f.uid,[0;32]).is_err());assert!(Archive::read(&f.directory(),&"11".repeat(32),f.uid,[1;32]).is_err());assert!(Archive::read(&f.directory(),&"22".repeat(32),f.uid,f.prepared.material().commitment()).is_err());assert!(Archive::read(&f.directory(),&"11".repeat(32),f.uid+1,f.prepared.material().commitment()).is_err());}
#[test]fn proxy_tls_renewal_archive_rejects_redirected_hardlinked_and_oversized_inputs(){for kind in 0..3{let f=Fixture::new();let p=f.root.path().join("leaf-0.pk8");let outside=f.root.path().join("outside");fs::rename(&p,&outside).unwrap();match kind{0=>symlink(&outside,&p).unwrap(),1=>fs::hard_link(&outside,&p).unwrap(),_=>f.write("leaf-0.pk8",&vec![0;KEY_LIMIT+1])};assert!(f.archive().is_err());}}
#[test]fn proxy_tls_renewal_expired_old_leafs_are_archive_data_only_and_new_leafs_are_live(){let f=Fixture::new();let a=f.expired_archive();let old=fs::read(f.root.path().join("leaf-0-0.der")).unwrap();assert!(!X509Certificate::from_der(&old).unwrap().1.validity().is_valid());let new=f.renew(&a).unwrap();assert_ne!(new.material().commitment(),a.commitment());assert!(VerifiedImport::read(&f.directory(),&"11".repeat(32),f.uid).is_err());f.write_material(new.material());assert!(VerifiedImport::read(&f.directory(),&"11".repeat(32),f.uid).is_ok());}
#[test]fn proxy_tls_renewal_reuses_exact_ca_without_exporting_issuer_key(){let f=Fixture::new();let a=f.archive().unwrap();let first=f.renew(&a).unwrap();let second=f.renew(&a).unwrap();assert_eq!(first.context(),f.prepared.context());assert_eq!(first.material().public_files().find(|(n,_)|*n=="local-ca.der").unwrap().1,f.prepared.ca());assert_ne!(first.material().commitment(),second.material().commitment());for(name,key)in first.material().private_files(){assert!(name.starts_with("leaf-")&&key!=f.prepared.ca_private());assert_ne!(key,f.prepared.material().private_files().find(|(n,_)|*n==name).unwrap().1);}assert_eq!(f.archive().unwrap().commitment(),a.commitment());}
#[test]fn proxy_tls_renewal_rejects_wrong_binary_and_oversized_issuer_keys(){let f=Fixture::new();let a=f.archive().unwrap();for key in [KeyPair::generate().unwrap().serialize_der(),b"\x89PNG\r\n".to_vec(),vec![0;KEY_LIMIT+1]]{assert!(issuer::renewal::prepare(&a,&key,&Fixture::hosts(),&f.upstreams,&"11".repeat(32),f.uid,milvago_browser_agent::Timestamp::now()).is_err());}}
#[test]fn proxy_tls_renewal_cannot_rebind_installation_account_scope_or_upstreams(){let f=Fixture::new();let a=f.archive().unwrap();for(installation,uid,hosts)in [("22".repeat(32),f.uid,Fixture::hosts()),("11".repeat(32),f.uid+1,Fixture::hosts()),("11".repeat(32),f.uid,vec!["a.example.com".into()]),("11".repeat(32),f.uid,vec!["a.example.com".into(),"c.example.com".into()])]{assert!(issuer::renewal::prepare(&a,f.prepared.ca_private(),&hosts,&f.upstreams,&installation,uid,milvago_browser_agent::Timestamp::now()).is_err());}let other=Fixture::new();assert!(issuer::renewal::prepare(&a,f.prepared.ca_private(),&Fixture::hosts(),&other.upstreams,&"11".repeat(32),f.uid,milvago_browser_agent::Timestamp::now()).is_err());}
#[test]fn proxy_tls_renewal_new_leaf_dates_stay_inside_original_ca(){let f=Fixture::new();let a=f.archive().unwrap();let new=f.renew(&a).unwrap();let(_,ca)=X509Certificate::from_der(a.ca()).unwrap();for(name,bytes)in new.material().public_files(){if name.starts_with("leaf-"){let(_,leaf)=X509Certificate::from_der(bytes).unwrap();assert!(leaf.validity().not_before>=ca.validity().not_before&&leaf.validity().not_after<=ca.validity().not_after);assert!(leaf.validity().is_valid());}}}
#[test]fn proxy_tls_renewal_expiring_ca_requires_rotation_and_old_clock_cannot_relax_live_validation(){let f=Fixture::new();let a=f.archive().unwrap();let(_,ca)=X509Certificate::from_der(a.ca()).unwrap();let after=milvago_browser_agent::Timestamp::from_unix(ca.validity().not_after.timestamp()-3600,0).unwrap();assert!(issuer::renewal::prepare(&a,f.prepared.ca_private(),&Fixture::hosts(),&f.upstreams,&"11".repeat(32),f.uid,after).is_err());assert!(issuer::renewal::prepare(&a,f.prepared.ca_private(),&Fixture::hosts(),&f.upstreams,&"11".repeat(32),f.uid,milvago_browser_agent::Timestamp::now()-::time::Duration::days(40)).is_err());}
fn near_expiry_ca(f:&Fixture,name:&str)->Vec<u8>{
    use rcgen::{NameConstraints,GeneralSubtree};
    let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.distinguished_name=DistinguishedName::new();ca.distinguished_name.push(DnType::CommonName,name);
    ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];ca.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
    ca.name_constraints=Some(NameConstraints{permitted_subtrees:Fixture::hosts().into_iter().map(GeneralSubtree::DnsName).collect(),excluded_subtrees:Vec::new()});
    ca.not_before=::time::OffsetDateTime::now_utc()-::time::Duration::minutes(5);ca.not_after=::time::OffsetDateTime::now_utc()+::time::Duration::days(10);
    ca.self_signed(&KeyPair::try_from(f.prepared.ca_private()).unwrap()).unwrap().der().to_vec()
}
#[test]fn proxy_tls_renewal_caps_real_leaf_expiry_at_the_earlier_ca_expiry(){let f=Fixture::new();let mut a=f.archive().unwrap();a.ca=near_expiry_ca(&f,&format!("Milvago {} Application Proxy",crate::extension_update::EDITION));let new=f.renew(&a).unwrap();let(_,ca)=X509Certificate::from_der(a.ca()).unwrap();for(name,bytes)in new.material().public_files(){if name.starts_with("leaf-"){let(_,leaf)=X509Certificate::from_der(bytes).unwrap();assert_eq!(leaf.validity().not_after,ca.validity().not_after);assert!(leaf.validity().is_valid());}}}
#[test]fn proxy_tls_renewal_rejects_self_consistent_other_subject_and_bad_ca_signature(){let f=Fixture::new();let mut a=f.archive().unwrap();a.ca=near_expiry_ca(&f,"Other Application CA");assert!(f.renew(&a).is_err());let mut a=f.archive().unwrap();let last=a.ca.len()-1;a.ca[last]^=1;assert!(f.renew(&a).is_err());}
