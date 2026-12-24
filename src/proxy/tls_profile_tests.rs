use super::*;
use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose,ExtendedKeyUsagePurpose,NameConstraints,GeneralSubtree};
use serde_json::json;
fn hosts()->Vec<String>{vec!["a.example.com".into(),"b.example.com".into()]}
fn prepared_for(names:&[String],installation:&str)->issuer::Prepared{
    let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];
    let der=ca.self_signed(&KeyPair::generate().unwrap()).unwrap();
    let request=json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"installation":installation,"roots":[STANDARD.encode(der.der())]});
    let upstreams=issuer::Upstreams::from_request(&serde_json::to_vec(&request).unwrap(),installation).unwrap();
    issuer::prepare(names,&upstreams,installation,1000,milvago_browser_agent::Timestamp::now()).unwrap()
}
fn ca_parameters()->CertificateParams{
    let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];ca.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
    ca.name_constraints=Some(NameConstraints{permitted_subtrees:hosts().into_iter().map(GeneralSubtree::DnsName).collect(),excluded_subtrees:Vec::new()});
    let now=::time::OffsetDateTime::from_unix_timestamp(milvago_browser_agent::Timestamp::now().timestamp()).unwrap();ca.not_before=now-::time::Duration::minutes(5);ca.not_after=now+::time::Duration::days(365);ca
}
#[test]fn proxy_tls_profile_exports_only_public_ca_and_bounded_deployment_files(){
    let installation="11".repeat(32);let value=prepared_for(&hosts(),&installation);let bundle=prepare(value.material(),&hosts(),&installation,1000).unwrap();
    assert_eq!(bundle.files().map(|(name,_)|name).collect::<BTreeSet<_>>(),BTreeSet::from(["ca.mobileconfig","local-ca.der","mdm-install.plist","mdm-remove.plist","trust.json"]));
    assert_eq!(bundle.files["local-ca.der"],value.ca());
    for key in std::iter::once(value.ca_private()).chain(value.material().private_files().map(|(_,key)|key)){
        let encoded=STANDARD.encode(key);
        for(_,bytes)in bundle.files(){assert!(!bytes.windows(key.len()).any(|part|part==key));assert!(!bytes.windows(encoded.len()).any(|part|part==encoded.as_bytes()));}
    }
    assert!(bundle.files().all(|(_,bytes)|bytes.len()<=PROFILE_LIMIT));let m:serde_json::Value=serde_json::from_slice(&bundle.files["trust.json"]).unwrap();assert_eq!(m["trust_state"],"not_observed");assert_eq!(m["profile_scope"],"System");
}
#[test]fn proxy_tls_profile_independent_plist_parser_checks_exact_profile_install_and_remove(){
    use std::{process::{Command,Stdio},io::Write};
    let installation="11".repeat(32);let value=prepared_for(&hosts(),&installation);let bundle=prepare(value.material(),&hosts(),&installation,1000).unwrap();
    let files=bundle.files().map(|(name,bytes)|(name,STANDARD.encode(bytes))).collect::<BTreeMap<_,_>>();
    let script=r#"import sys,json,base64,plistlib,hashlib,uuid
v={k:base64.b64decode(b,validate=True)for k,b in json.load(sys.stdin).items()}
m=json.loads(v['trust.json']);p=plistlib.loads(v['ca.mobileconfig']);i=plistlib.loads(v['mdm-install.plist']);r=plistlib.loads(v['mdm-remove.plist'])
assert p['PayloadType']=='Configuration' and p['PayloadVersion']==1 and p['PayloadScope']=='System' and p['PayloadRemovalDisallowed'] is False
assert len(p['PayloadContent'])==1
c=p['PayloadContent'][0]
assert c['PayloadType']=='com.apple.security.root' and c['PayloadVersion']==1 and c['PayloadContent']==v['local-ca.der'] and c['PayloadCertificateFileName']=='local-ca.der'
assert set(c)=={'PayloadType','PayloadVersion','PayloadIdentifier','PayloadUUID','PayloadDisplayName','PayloadCertificateFileName','PayloadContent'}
assert set(i)==set(r)=={'Command','CommandUUID'} and set(i['Command'])=={'RequestType','Payload'} and set(r['Command'])=={'RequestType','Identifier'}
assert i['Command']=={'RequestType':'InstallProfile','Payload':v['ca.mobileconfig']}
assert r['Command']=={'RequestType':'RemoveProfile','Identifier':p['PayloadIdentifier']}
assert p['PayloadIdentifier']==m['profile_identifier'] and c['PayloadIdentifier']==p['PayloadIdentifier']+'.certificate'
assert r['Command']['Identifier'] not in (p['PayloadUUID'],c['PayloadUUID'],c['PayloadIdentifier'])
ids=[p['PayloadUUID'],c['PayloadUUID'],i['CommandUUID'],r['CommandUUID']]
assert len(set(ids))==4 and all(uuid.UUID(v).version==4 for v in ids)
assert ids==[m['profile_uuid'],m['certificate_uuid'],m['install_command_uuid'],m['remove_command_uuid']]
for file,key in [('ca.mobileconfig','profile_sha256'),('mdm-install.plist','install_command_sha256'),('mdm-remove.plist','remove_command_sha256'),('local-ca.der','certificate_sha256')]:assert hashlib.sha256(v[file]).hexdigest()==m[key]
assert m['trust_state']=='not_observed' and m['profile_scope']=='System' and m['certificate_constraints']=='dns_subtrees_encoded'
print('TLS_PROFILE_PLIST_OK')"#;
    let scratch=std::env::var_os("TMPDIR").expect("isolated TMPDIR");
    let mut child=Command::new("/usr/bin/python3").args(["-I","-B","-c",script]).env_clear().env("PATH","/usr/bin:/bin").env("HOME",&scratch).env("TMPDIR",scratch).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    child.stdin.take().unwrap().write_all(&serde_json::to_vec(&files).unwrap()).unwrap();let out=child.wait_with_output().unwrap();assert!(out.status.success(),"{}",String::from_utf8_lossy(&out.stderr));assert_eq!(out.stdout,b"TLS_PROFILE_PLIST_OK\n");
}
#[test]fn proxy_tls_profile_identifiers_bind_installation_and_ca_while_uuids_are_fresh(){
    let installation="11".repeat(32);let value=prepared_for(&hosts(),&installation);let a=prepare(value.material(),&hosts(),&installation,1000).unwrap();let b=prepare(value.material(),&hosts(),&installation,1000).unwrap();
    let manifest=|value:&Bundle|serde_json::from_slice::<serde_json::Value>(&value.files["trust.json"]).unwrap();let ma=manifest(&a);let mb=manifest(&b);
    assert_eq!(ma["profile_identifier"],mb["profile_identifier"]);assert_ne!(ma["profile_uuid"],mb["profile_uuid"]);assert_ne!(a.commitment(),b.commitment());
    let other=prepared_for(&hosts(),&installation);let c=prepare(other.material(),&hosts(),&installation,1000).unwrap();assert_ne!(ma["profile_identifier"],manifest(&c)["profile_identifier"]);
    let installation2="22".repeat(32);let value2=prepared_for(&hosts(),&installation2);let d=prepare(value2.material(),&hosts(),&installation2,1000).unwrap();assert_ne!(ma["profile_identifier"],manifest(&d)["profile_identifier"]);
}
#[test]fn proxy_tls_profile_refuses_broad_wrong_purpose_curve_and_unknown_critical_ca(){
    let valid=ca_parameters().self_signed(&KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()).unwrap();certificate(valid.der(),&hosts()).unwrap();
    for kind in 0..8{let mut ca=ca_parameters();let mut key=KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();match kind{
        0=>ca.name_constraints=None,1=>ca.name_constraints.as_mut().unwrap().permitted_subtrees=vec![GeneralSubtree::DnsName("example.com".into())],
        2=>ca.name_constraints.as_mut().unwrap().excluded_subtrees=vec![GeneralSubtree::DnsName("blocked.example.com".into())],3=>ca.is_ca=IsCa::Ca(BasicConstraints::Unconstrained),
        4=>ca.key_usages.push(KeyUsagePurpose::DigitalSignature),5=>ca.extended_key_usages.push(ExtendedKeyUsagePurpose::ClientAuth),
        6=>key=KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap(),
        _=>{let mut extension=rcgen::CustomExtension::from_oid_content(&[1,3,6,1,4,1,55555,2],vec![5,0]);extension.set_criticality(true);ca.custom_extensions.push(extension);},
    }let cert=ca.self_signed(&key).unwrap();assert!(certificate(cert.der(),&hosts()).is_err(),"variant {kind}");}
}
#[test]fn proxy_tls_profile_rejects_real_corrupt_self_signature_and_trailing_der(){
    let cert=ca_parameters().self_signed(&KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()).unwrap();let original=cert.der().to_vec();certificate(&original,&hosts()).unwrap();let mut bad=original.clone();*bad.last_mut().unwrap()^=1;assert!(certificate(&bad,&hosts()).is_err());let mut extra=original;extra.push(0);assert!(certificate(&extra,&hosts()).is_err());
}
#[test]fn proxy_tls_profile_requires_exact_critical_dns_constraint_der_without_hidden_distances(){
    for kind in 0..3{let mut ca=ca_parameters();ca.name_constraints=None;
        let bytes=if kind==0{constraints(&hosts())}else{let subtrees=hosts().iter().flat_map(|host|der(0x30,&[der(0x82,host.as_bytes()),der(if kind==1{0x80}else{0x81},&[1])].concat())).collect::<Vec<_>>();der(0x30,&der(0xa0,&subtrees))};
        let mut extension=rcgen::CustomExtension::from_oid_content(&[2,5,29,30],bytes);extension.set_criticality(kind!=0);ca.custom_extensions.push(extension);let cert=ca.self_signed(&KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()).unwrap();assert!(certificate(cert.der(),&hosts()).is_err());
    }
}
#[test]fn proxy_tls_profile_rejects_context_rebinding_unordered_hosts_and_text_payload_attacks(){
    let installation="11".repeat(32);let value=prepared_for(&hosts(),&installation);
    for names in [vec![],vec!["b.example.com".into(),"a.example.com".into()],vec!["a.example.com".into()],vec!["a.example.com".into(),"a.example.com".into()],vec!["*.example.com".into()],vec!["data:image/png;base64,AAAA".into()],vec!["a.example.com</data><key>PayloadType</key>".into()]]{assert!(prepare(value.material(),&names,&installation,1000).is_err());}
    for uid in [0,1001,i32::MAX as u32+1,u32::MAX]{assert!(prepare(value.material(),&hosts(),&installation,uid).is_err());}
    for id in ["22".repeat(32),"image/png".into(),"11".repeat(33)]{assert!(prepare(value.material(),&hosts(),&id,1000).is_err());}
}
#[test]fn proxy_tls_profile_refuses_invalid_duplicate_or_non_v4_uuids(){
    let installation="11".repeat(32);let value=prepared_for(&hosts(),&installation);let context=context(value.material(),&hosts(),&installation,1000).unwrap();
    for invalid in [uuid::Uuid::nil(),uuid::Uuid::max(),uuid::Uuid::from_bytes([1;16])]{let mut ids=random_ids().unwrap();ids[2]=invalid;assert!(prepare_with(value.material(),&hosts(),&installation,1000,context,ids).is_err());}
    let mut ids=random_ids().unwrap();ids[3]=ids[0];assert!(prepare_with(value.material(),&hosts(),&installation,1000,context,ids).is_err());assert!(prepare_with(value.material(),&hosts(),&installation,1000,[0;32],random_ids().unwrap()).is_err());
}
#[test]fn proxy_tls_profile_accepts_full_host_set_but_not_expired_future_or_long_lived_ca(){
    let installation="11".repeat(32);let names=(0..32).map(|i|format!("h{i:02}.example.com")).collect::<Vec<_>>();let value=prepared_for(&names,&installation);let bundle=prepare(value.material(),&names,&installation,1000).unwrap();assert!(bundle.files.values().map(Vec::len).sum::<usize>()<=128*1024);
    for kind in 0..3{let mut ca=ca_parameters();match kind{0=>{ca.not_before=rcgen::date_time_ymd(2000,1,1);ca.not_after=rcgen::date_time_ymd(2001,1,1);},1=>{ca.not_before=rcgen::date_time_ymd(2200,1,1);ca.not_after=rcgen::date_time_ymd(2201,1,1);},_=>ca.not_after=ca.not_before+::time::Duration::days(367)}let cert=ca.self_signed(&KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap()).unwrap();assert!(certificate(cert.der(),&hosts()).is_err());}
}
