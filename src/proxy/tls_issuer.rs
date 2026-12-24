//! Fresh per-installation material. No installed issuer is read or adopted here.
use super::*;
use rcgen::{CertificateParams,KeyPair,IsCa,BasicConstraints,KeyUsagePurpose,ExtendedKeyUsagePurpose,Issuer,DistinguishedName,DnType,NameConstraints,GeneralSubtree};
#[path="tls_renewal.rs"]
pub(in crate::proxy) mod renewal;

pub(in crate::proxy) const UPSTREAM_INPUT_LIMIT:usize=2*1024*1024;
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamDocument{schema:u32,edition:String,release:String,installation:String,roots:Vec<String>}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpstreamRequest{schema:u32,edition:String,release:String,installation:String,roots:Vec<String>}
impl Drop for UpstreamRequest{fn drop(&mut self){use zeroize::Zeroize;self.roots.zeroize();}}
pub(in crate::proxy) struct Upstreams{document:Vec<u8>,roots:Vec<Vec<u8>>,commitment:[u8;32]}
impl Upstreams{
    fn document(bytes:&[u8],installation:&str)->Result<UpstreamDocument,Error>{
        if bytes.is_empty()||bytes.len()>32*1024{return Err(Error::Document);}
        let document:UpstreamDocument=serde_json::from_slice(bytes).map_err(|_|Error::Document)?;
        if document.schema!=1||document.edition!=crate::extension_update::EDITION||document.release!=env!("CARGO_PKG_VERSION")
            ||document.installation!=installation||!hex(installation)||!(1..=256).contains(&document.roots.len()){return Err(Error::Binding);}
        Ok(document)
    }
    pub(in crate::proxy) fn read(source:&Directory,installation:&str)->Result<Self,Error>{
        let bytes=source.read("upstream.json",32*1024,true).map_err(|_|Error::Source)?;
        let document=Self::document(&bytes,installation)?;
        let mut roots=Vec::new();let mut total=0usize;
        for index in 0..document.roots.len(){
            let root=source.read(&format!("upstream-{index}.der"),CERTIFICATE_LIMIT,true).map_err(|_|Error::Source)?;
            total=total.checked_add(root.len()).ok_or(Error::Trust)?;
            if total>1024*1024{return Err(Error::Trust);}roots.push(root);
        }
        Self::from_captured(bytes,roots,installation)
    }
    pub(in crate::proxy) fn from_request(bytes:&[u8],installation:&str)->Result<Self,Error>{
        if bytes.is_empty()||bytes.len()>UPSTREAM_INPUT_LIMIT{return Err(Error::Document);}
        let request:UpstreamRequest=serde_json::from_slice(bytes).map_err(|_|Error::Document)?;
        if request.schema!=1||request.edition!=crate::extension_update::EDITION||request.release!=env!("CARGO_PKG_VERSION")
            ||request.installation!=installation||!hex(installation)||!(1..=256).contains(&request.roots.len()){return Err(Error::Binding);}
        let roots=decode_request_roots(&request.roots)?;
        let document=UpstreamDocument{schema:request.schema,edition:request.edition.clone(),release:request.release.clone(),installation:request.installation.clone(),roots:roots.iter().map(|root|digest_hex(root)).collect()};
        Self::from_captured(serde_json::to_vec(&document).map_err(|_|Error::Document)?,roots,installation)
    }
    fn from_captured(bytes:Vec<u8>,captured:Vec<Vec<u8>>,installation:&str)->Result<Self,Error>{
        let document=Self::document(&bytes,installation)?;
        if captured.len()!=document.roots.len(){return Err(Error::Document);}
        let mut seen=BTreeSet::new();let mut roots=Vec::new();let mut total=0usize;let mut commitments=Vec::new();
        let mut store=RootCertStore::empty();
        for(index,(hash,root))in document.roots.iter().zip(captured).enumerate(){
            if !hex(hash)||!seen.insert(hash){return Err(Error::Document);}
            total=total.checked_add(root.len()).ok_or(Error::Trust)?;
            if root.is_empty()||root.len()>CERTIFICATE_LIMIT||total>1024*1024||digest_hex(&root)!=*hash{return Err(Error::Trust);}
            ca_key(&root)?;store.add(CertificateDer::from(root.clone())).map_err(|_|Error::Trust)?;
            commitments.extend_from_slice(&super::super::policy::digest(b"milvago.proxy.tls-upstream.root.v1",&[&(index as u32).to_be_bytes(),&root]));roots.push(root);
        }
        let commitment=super::super::policy::digest(b"milvago.proxy.tls-upstream.v1",&[&bytes,&commitments]);
        Ok(Self{document:bytes,roots,commitment})
    }
    pub(in crate::proxy) fn files(&self)->impl Iterator<Item=(String,&[u8])>{
        std::iter::once(("upstream.json".to_owned(),self.document.as_slice())).chain(self.roots.iter().enumerate().map(|(index,root)|(format!("upstream-{index}.der"),root.as_slice())))
    }
    pub(in crate::proxy) fn commitment(&self)->[u8;32]{self.commitment}
}
pub(in crate::proxy) struct Prepared{material:VerifiedImport,ca:Vec<u8>,key:Zeroizing<Vec<u8>>,context:[u8;32]}
impl Prepared{
    pub(in crate::proxy) fn material(&self)->&VerifiedImport{&self.material}
    pub(in crate::proxy) fn ca(&self)->&[u8]{&self.ca}
    pub(in crate::proxy) fn ca_private(&self)->&[u8]{&self.key}
    pub(in crate::proxy) fn context(&self)->[u8;32]{self.context}
}
pub(in crate::proxy) fn context(hosts:&[String],upstreams:&Upstreams,installation:&str,uid:u32)->Result<[u8;32],Error>{
    if !(1..=32).contains(&hosts.len())||hosts.iter().collect::<BTreeSet<_>>().len()!=hosts.len()||!hex(installation)
        ||uid==0||uid>i32::MAX as u32{return Err(Error::Binding);}
    Scope::new(hosts.iter().cloned()).map_err(|_|Error::Binding)?;
    let hosts=serde_json::to_vec(hosts).map_err(|_|Error::Document)?;
    Ok(super::super::policy::digest(b"milvago.proxy.tls-generation.v1",&[installation.as_bytes(),&uid.to_be_bytes(),&hosts,&upstreams.commitment]))
}
pub(in crate::proxy) fn prepare(hosts:&[String],upstreams:&Upstreams,installation:&str,uid:u32,now:milvago_browser_agent::Timestamp)->Result<Prepared,Error>{
    let context=context(hosts,upstreams,installation,uid)?;
    let now=::time::OffsetDateTime::from_unix_timestamp(now.timestamp()).map_err(|_|Error::Certificate)?;
    let before=now.checked_sub(::time::Duration::minutes(5)).ok_or(Error::Certificate)?;
    let mut ca=CertificateParams::new(Vec::<String>::new()).map_err(|_|Error::Certificate)?;
    ca.distinguished_name=DistinguishedName::new();ca.distinguished_name.push(DnType::CommonName,format!("Milvago {} Application Proxy",crate::extension_update::EDITION));
    ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];
    ca.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
    ca.not_before=before;ca.not_after=now.checked_add(::time::Duration::days(365)).ok_or(Error::Certificate)?;
    // DNS constraints describe subtrees. Exact host authorization still belongs
    // to the leaf SAN and the authenticated application/flow policy.
    ca.name_constraints=Some(NameConstraints{permitted_subtrees:hosts.iter().cloned().map(GeneralSubtree::DnsName).collect(),excluded_subtrees:Vec::new()});
    // Match the exact local MDM trust profile even if rcgen changes its default curve.
    let ca_key=KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).map_err(|_|Error::Key)?;let key=Zeroizing::new(ca_key.serialize_der());
    let certificate=ca.self_signed(&ca_key).map_err(|_|Error::Certificate)?.der().to_vec();
    let issuer=Issuer::new(ca,ca_key);
    let mut public=BTreeMap::from([("local-ca.der".into(),certificate.clone())]);let mut keys=BTreeMap::new();let mut identities=Vec::new();
    for(index,host)in hosts.iter().enumerate(){
        let mut parameters=CertificateParams::new(vec![host.clone()]).map_err(|_|Error::Certificate)?;
        parameters.distinguished_name=DistinguishedName::new();parameters.distinguished_name.push(DnType::CommonName,"Milvago Application Proxy");
        parameters.key_usages=vec![KeyUsagePurpose::DigitalSignature];parameters.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        parameters.not_before=before;parameters.not_after=now.checked_add(::time::Duration::days(30)).ok_or(Error::Certificate)?;
        let leaf_key=KeyPair::generate().map_err(|_|Error::Key)?;
        let leaf=parameters.signed_by(&leaf_key,&issuer).map_err(|_|Error::Certificate)?.der().to_vec();
        let key=Zeroizing::new(leaf_key.serialize_der());
        identities.push(Identity{host:host.clone(),chain_sha256:vec![digest_hex(&leaf)],key_sha256:digest_hex(&key)});
        public.insert(format!("leaf-{index}-0.der"),leaf);keys.insert(format!("leaf-{index}.pk8"),key);
    }
    for(index,root)in upstreams.roots.iter().enumerate(){public.insert(format!("upstream-{index}.der"),root.clone());}
    let document=Document{schema:1,edition:crate::extension_update::EDITION.into(),release:env!("CARGO_PKG_VERSION").into(),service_uid:uid,installation:installation.into(),
        local_ca_sha256:digest_hex(&certificate),upstream_roots:upstreams.roots.iter().map(|root|digest_hex(root)).collect(),identities};
    public.insert("tls.json".into(),serde_json::to_vec(&document).map_err(|_|Error::Document)?);
    // Reuse the real import validator, rather than trusting generator settings.
    let material=VerifiedImport::from_captured(public,keys,installation,uid)?;
    Ok(Prepared{material,ca:certificate,key,context})
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::json;
    use std::{fs,os::unix::fs::{PermissionsExt,symlink}};
    struct Fixture{root:tempfile::TempDir,document:serde_json::Value}
    impl Fixture{
        fn new()->Self{
            let root=tempfile::tempdir().unwrap();fs::set_permissions(root.path(),fs::Permissions::from_mode(0o700)).unwrap();
            let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];
            let cert=ca.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec();
            let value=Self{root,document:json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"installation":"11".repeat(32),"roots":[digest_hex(&cert)]})};
            value.write("upstream-0.der",&cert);value.save();value
        }
        fn write(&self,name:&str,bytes:&[u8]){let path=self.root.path().join(name);fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}
        fn save(&self){self.write("upstream.json",&serde_json::to_vec(&self.document).unwrap());}
        fn read(&self)->Result<Upstreams,Error>{Upstreams::read(&Directory::fixture(self.root.path()).unwrap(),&"11".repeat(32))}
        fn prepare(&self,hosts:&[String])->Prepared{prepare(hosts,&self.read().unwrap(),&"11".repeat(32),1000,milvago_browser_agent::Timestamp::now()).unwrap()}
    }
    #[test]fn proxy_tls_issuer_generates_complete_importable_host_scoped_material_without_ca_key_export(){
        let f=Fixture::new();let hosts=vec!["a.example.com".into(),"b.example.com".into()];let value=f.prepare(&hosts);
        super::super::profile::certificate(value.ca(),&hosts).unwrap();
        assert_eq!(value.material().public_files().count(),5);assert_eq!(value.material().private_files().count(),2);
        let ca_key=KeyPair::try_from(value.ca_private()).unwrap();let spki=rcgen::PublicKeyData::subject_public_key_info(&ca_key);let(_,key)=SubjectPublicKeyInfo::from_der(&spki).unwrap();assert_eq!(public_key_identity(&key).unwrap(),parsed_key(value.ca()).unwrap());
        let mut seen=BTreeSet::new();
        for(name,bytes)in value.material().public_files(){assert!(!name.ends_with(".pk8")&&bytes!=value.ca_private());}
        for(_,key)in value.material().private_files(){assert!(key!=value.ca_private()&&seen.insert(digest_hex(key)));}
        let(_,ca)=X509Certificate::from_der(value.ca()).unwrap();assert_eq!(ca.basic_constraints().unwrap().unwrap().value.path_len_constraint,Some(0));
        let ca_span=ca.validity().not_after.timestamp()-ca.validity().not_before.timestamp();assert_eq!(ca_span,365*86400+300);
        assert!(ca.extensions().iter().any(|extension|extension.oid.to_id_string()=="2.5.29.30"&&extension.critical));
        for(index,host)in hosts.iter().enumerate(){
            let bytes=&value.material.public[&format!("leaf-{index}-0.der")];leaf(bytes,host).unwrap();
            let(_,cert)=X509Certificate::from_der(bytes).unwrap();assert_eq!(cert.validity().not_after.timestamp()-cert.validity().not_before.timestamp(),30*86400+300);
        }
    }
    #[test]fn proxy_tls_issuer_captured_layout_cannot_smuggle_an_issuer_key_into_either_export_set(){
        let f=Fixture::new();let value=f.prepare(&["example.com".into()]);
        for private in [false,true]{let mut public=value.material.public.clone();let mut keys=value.material.keys.clone();
            if private{keys.insert("issuer-ca.pk8".into(),Zeroizing::new(value.ca_private().to_vec()));}else{public.insert("issuer-ca.pk8".into(),value.ca_private().to_vec());}
            assert!(VerifiedImport::from_captured(public,keys,&"11".repeat(32),1000).is_err());
        }
    }
    #[test]fn proxy_tls_issuer_name_constraints_reject_a_real_outside_subtree_signature(){
        let f=Fixture::new();let value=f.prepare(&["example.com".into()]);let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.distinguished_name=DistinguishedName::new();ca.distinguished_name.push(DnType::CommonName,format!("Milvago {} Application Proxy",crate::extension_update::EDITION));
        let issuer=Issuer::new(ca,KeyPair::try_from(value.ca_private()).unwrap());let key=KeyPair::generate().unwrap();
        let mut parameters=CertificateParams::new(vec!["outside.invalid".into()]).unwrap();parameters.key_usages=vec![KeyUsagePurpose::DigitalSignature];parameters.extended_key_usages=vec![ExtendedKeyUsagePurpose::ServerAuth];
        let outside=parameters.signed_by(&key,&issuer).unwrap();let mut roots=RootCertStore::empty();roots.add(CertificateDer::from(value.ca().to_vec())).unwrap();
        let verifier=WebPkiServerVerifier::builder_with_provider(Arc::new(roots),Arc::new(rustls::crypto::ring::default_provider())).build().unwrap();
        let inside=CertificateDer::from(value.material.public["leaf-0-0.der"].clone());
        assert!(verifier.verify_server_cert(&inside,&[],&ServerName::try_from("example.com").unwrap(),&[],UnixTime::now()).is_ok());
        assert!(verifier.verify_server_cert(outside.der(),&[],&ServerName::try_from("outside.invalid").unwrap(),&[],UnixTime::now()).is_err());
    }
    #[test]fn proxy_tls_issuer_separate_invocations_never_reuse_ca_or_leaf_key_material(){
        let f=Fixture::new();let a=f.prepare(&["example.com".into()]);let b=f.prepare(&["example.com".into()]);
        assert!(a.ca_private()!=b.ca_private());assert!(a.material.keys["leaf-0.pk8"].as_slice()!=b.material.keys["leaf-0.pk8"].as_slice());
        assert_ne!(a.material.commitment(),b.material.commitment());assert_eq!(a.context(),b.context());
    }
    #[test]fn proxy_tls_issuer_refuses_empty_duplicate_wildcard_binary_like_and_unbounded_hosts(){
        let f=Fixture::new();let upstreams=f.read().unwrap();
        for hosts in [vec![],vec!["example.com".into(),"example.com".into()],vec!["*.example.com".into()],vec!["data:image/png;base64,AAAA".into()],(0..33).map(|i|format!("h{i}.example.com")).collect()]{
            assert!(prepare(&hosts,&upstreams,&"11".repeat(32),1000,milvago_browser_agent::Timestamp::now()).is_err());
        }
        for uid in [0,i32::MAX as u32+1,u32::MAX]{assert!(prepare(&["example.com".into()],&upstreams,&"11".repeat(32),uid,milvago_browser_agent::Timestamp::now()).is_err());}
        assert!(prepare(&["example.com".into()],&upstreams,"image/png",1000,milvago_browser_agent::Timestamp::now()).is_err());
    }
    #[test]fn proxy_tls_issuer_full_bounded_host_set_is_generated_without_truncation(){
        let f=Fixture::new();let hosts=(0..32).map(|i|format!("h{i:02}.example.com")).collect::<Vec<_>>();let value=f.prepare(&hosts);
        let document:Document=serde_json::from_slice(&value.material.public["tls.json"]).unwrap();assert_eq!(document.identities.into_iter().map(|v|v.host).collect::<Vec<_>>(),hosts);assert_eq!(value.material.private_files().count(),32);
    }
    #[test]fn proxy_tls_issuer_upstream_manifest_is_closed_bound_and_not_a_host_or_path_request(){
        let mut f=Fixture::new();let original=f.document.clone();
        for(key,value)in [("schema",json!(2)),("edition",json!("other")),("release",json!("0.0.0")),("installation",json!({"mime":"image/png","bytes":[1,2]})),("roots",json!([])),("roots",json!(vec!["11".repeat(32);257])),("path",json!("/outside"))]{
            f.document=original.clone();f.document[key]=value;f.save();assert!(f.read().is_err());
        }
        f.document=original.clone();f.document["roots"]=json!([original["roots"][0],original["roots"][0]]);f.save();assert!(f.read().is_err());
    }
    #[test]fn proxy_tls_issuer_upstream_requires_private_regular_single_link_real_ca_bytes(){
        for kind in 0..5{let mut f=Fixture::new();let path=f.root.path().join("upstream-0.der");match kind{
            0=>fs::remove_file(&path).unwrap(),1=>{fs::rename(&path,f.root.path().join("original.der")).unwrap();symlink("original.der",&path).unwrap();},
            2=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),3=>fs::hard_link(&path,f.root.path().join("linked.der")).unwrap(),
            _=>{f.write("upstream-0.der",b"image/png");f.document["roots"]=json!([digest_hex(b"image/png")]);f.save();}
        }assert!(f.read().is_err());}
    }
    #[test]fn proxy_tls_issuer_cannot_publish_already_expired_or_not_yet_valid_generated_material(){
        let f=Fixture::new();let upstreams=f.read().unwrap();
        for days in [-366,366]{assert!(prepare(&["example.com".into()],&upstreams,&"11".repeat(32),1000,milvago_browser_agent::Timestamp::now()+::time::Duration::days(days)).is_err());}
    }

    fn upstream_request(f:&Fixture)->serde_json::Value{
        use base64::{Engine as _,engine::general_purpose::STANDARD};
        let mut request=f.document.clone();request["roots"]=json!([STANDARD.encode(fs::read(f.root.path().join("upstream-0.der")).unwrap())]);request
    }
    fn parse_upstreams(value:&serde_json::Value)->Result<Upstreams,Error>{Upstreams::from_request(&serde_json::to_vec(value).unwrap(),&"11".repeat(32))}
    #[test]fn proxy_tls_upstreams_request_roundtrips_through_the_actual_private_reader(){
        let f=Fixture::new();let value=parse_upstreams(&upstream_request(&f)).unwrap();let directory=tempfile::tempdir().unwrap();fs::set_permissions(directory.path(),fs::Permissions::from_mode(0o700)).unwrap();
        for(name,bytes)in value.files(){let p=directory.path().join(name);fs::write(&p,bytes).unwrap();fs::set_permissions(p,fs::Permissions::from_mode(0o600)).unwrap();}
        let read=Upstreams::read(&Directory::fixture(directory.path()).unwrap(),&"11".repeat(32)).unwrap();assert_eq!(read.commitment(),value.commitment());assert_eq!(value.files().count(),2);
        let document:serde_json::Value=serde_json::from_slice(&value.document).unwrap();assert_eq!(document["roots"][0],f.document["roots"][0]);assert!(!value.document.windows(9).any(|v|v==b"BEGIN KEY"));
    }
    #[test]fn proxy_tls_upstreams_request_refuses_wrong_binding_unknown_fields_and_binary_values(){
        let f=Fixture::new();let good=upstream_request(&f);
        for(key,value)in [("schema",json!(2)),("edition",json!("other")),("release",json!("0.0.0")),("installation",json!("22".repeat(32))),("installation",json!({"mime":"image/png"})),("roots",json!([{"image":[1,2]}])),("path",json!("/outside")),("approved",json!(true))]{
            let mut changed=good.clone();changed[key]=value;assert!(parse_upstreams(&changed).is_err(),"{key}");
        }
        let raw=serde_json::to_string(&good).unwrap();let duplicate=raw.replacen("\"schema\":1","\"schema\":1,\"schema\":1",1);assert_ne!(raw,duplicate);assert!(Upstreams::from_request(duplicate.as_bytes(),&"11".repeat(32)).is_err());
    }
    #[test]fn proxy_tls_upstreams_request_rejects_encoded_images_keys_and_noncanonical_base64(){
        use base64::{Engine as _,engine::general_purpose::STANDARD};
        let f=Fixture::new();let mut request=upstream_request(&f);let key=KeyPair::generate().unwrap();
        for text in ["data:image/png;base64,AAAA".into(),"A===".into(),"AA".into(),"AB==".into(),STANDARD.encode(b"\x89PNG\r\n"),STANDARD.encode(key.serialize_der()),"".into(),"A".repeat(CERTIFICATE_LIMIT.div_ceil(3)*4+1)]{
            request["roots"]=json!([text]);assert!(parse_upstreams(&request).is_err());
        }
    }
    #[test]fn proxy_tls_upstreams_request_rejects_non_ca_wrong_usage_expired_and_future_certificates(){
        use base64::{Engine as _,engine::general_purpose::STANDARD};
        let f=Fixture::new();let mut request=upstream_request(&f);
        for kind in 0..4{let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];
            match kind{0=>ca.is_ca=IsCa::NoCa,1=>ca.key_usages=vec![KeyUsagePurpose::DigitalSignature],2=>{ca.not_before=rcgen::date_time_ymd(2000,1,1);ca.not_after=rcgen::date_time_ymd(2001,1,1);},_=>{ca.not_before=rcgen::date_time_ymd(2200,1,1);ca.not_after=rcgen::date_time_ymd(2201,1,1);}}
            let der=ca.self_signed(&KeyPair::generate().unwrap()).unwrap();request["roots"]=json!([STANDARD.encode(der.der())]);assert!(parse_upstreams(&request).is_err());
        }
    }
    #[test]fn proxy_tls_upstreams_request_rejects_duplicate_roots_without_collapsing_order(){
        let f=Fixture::new();let mut request=upstream_request(&f);let first=request["roots"][0].clone();request["roots"]=json!([first.clone(),first]);assert!(parse_upstreams(&request).is_err());
        let other=Fixture::new();let second=upstream_request(&other)["roots"][0].clone();request["roots"]=json!([request["roots"][0],second]);let a=parse_upstreams(&request).unwrap();request["roots"].as_array_mut().unwrap().reverse();let b=parse_upstreams(&request).unwrap();assert_ne!(a.commitment(),b.commitment());
    }
    #[test]fn proxy_tls_upstreams_request_accepts_256_real_roots_and_refuses_257_or_empty(){
        use base64::{Engine as _,engine::general_purpose::STANDARD};
        let f=Fixture::new();let mut request=upstream_request(&f);let key=KeyPair::generate().unwrap();let mut roots=Vec::new();
        for i in 0..256{let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];ca.serial_number=Some((i as u64+1).into());roots.push(STANDARD.encode(ca.self_signed(&key).unwrap().der()));}
        request["roots"]=json!(roots);let value=parse_upstreams(&request).unwrap();assert_eq!(value.files().count(),257);assert_eq!(value.roots.len(),256);
        let extra=request["roots"][0].clone();request["roots"].as_array_mut().unwrap().push(extra);assert!(parse_upstreams(&request).is_err());request["roots"]=json!([]);assert!(parse_upstreams(&request).is_err());
    }
    #[test]fn proxy_tls_upstreams_request_enforces_exact_input_bound_and_rejects_truncation(){
        let f=Fixture::new();let mut raw=serde_json::to_vec(&upstream_request(&f)).unwrap();raw.resize(UPSTREAM_INPUT_LIMIT,b' ');assert!(Upstreams::from_request(&raw,&"11".repeat(32)).is_ok());raw.push(b' ');assert!(Upstreams::from_request(&raw,&"11".repeat(32)).is_err());
        for raw in [b"".as_slice(),b"{",b"\x89PNG\r\n",b"[]",b"null"]{assert!(Upstreams::from_request(raw,&"11".repeat(32)).is_err());}
    }
    #[test]fn proxy_tls_upstreams_request_rejects_concatenated_der_and_trailing_private_bytes(){
        use base64::{Engine as _,engine::general_purpose::STANDARD};
        let f=Fixture::new();let good=fs::read(f.root.path().join("upstream-0.der")).unwrap();let mut request=upstream_request(&f);
        for tail in [good.clone(),KeyPair::generate().unwrap().serialize_der(),vec![0]]{let mut der=good.clone();der.extend_from_slice(&tail);request["roots"]=json!([STANDARD.encode(der)]);assert!(parse_upstreams(&request).is_err());}
    }

    #[test]fn proxy_tls_upstreams_request_enforces_exact_certificate_and_total_der_bounds(){
        use base64::{Engine as _,engine::general_purpose::STANDARD};
        let key=KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let make=|serial:u64,padding:usize|{
            let mut ca=CertificateParams::new(Vec::<String>::new()).unwrap();ca.is_ca=IsCa::Ca(BasicConstraints::Constrained(0));ca.key_usages=vec![KeyUsagePurpose::KeyCertSign];ca.serial_number=Some(serial.into());
            ca.custom_extensions.push(rcgen::CustomExtension::from_oid_content(&[1,3,6,1,4,1,55555,1],vec![0;padding]));ca.self_signed(&key).unwrap().der().to_vec()
        };
        let mut padding=0;
        for _ in 0..6{let size=make(1,padding).len();if size==CERTIFICATE_LIMIT{break;}padding=if size<CERTIFICATE_LIMIT{padding+CERTIFICATE_LIMIT-size}else{padding-(size-CERTIFICATE_LIMIT)};}
        let exact=make(1,padding);assert_eq!(exact.len(),CERTIFICATE_LIMIT);
        let f=Fixture::new();let mut request=upstream_request(&f);let mut roots=Vec::new();
        for serial in 1..=64{let root=make(serial,padding);assert_eq!(root.len(),CERTIFICATE_LIMIT);roots.push(STANDARD.encode(root));}
        request["roots"]=json!(roots);let parsed=parse_upstreams(&request).unwrap();assert_eq!(parsed.roots.iter().map(Vec::len).sum::<usize>(),1024*1024);
        request["roots"].as_array_mut().unwrap().push(json!(STANDARD.encode(make(65,padding))));assert!(parse_upstreams(&request).is_err());
        let prefix=request["roots"].as_array().unwrap()[..63].to_vec();
        for extra in 0..=1{
            let a=make(65,padding-CERTIFICATE_LIMIT/2);let b=make(66,padding-CERTIFICATE_LIMIT/2+extra);
            assert_eq!(a.len(),CERTIFICATE_LIMIT/2);assert_eq!(b.len(),CERTIFICATE_LIMIT/2+extra);
            assert_eq!(63*CERTIFICATE_LIMIT+a.len()+b.len(),1024*1024+extra);
            let mut mixed=prefix.clone();mixed.push(json!(STANDARD.encode(a)));mixed.push(json!(STANDARD.encode(b)));request["roots"]=json!(mixed);
            assert_eq!(parse_upstreams(&request).is_ok(),extra==0,"mixed roots at total bound plus {extra}");
        }
        let oversized=make(1,padding+1);assert_eq!(oversized.len(),CERTIFICATE_LIMIT+1);request["roots"]=json!([STANDARD.encode(oversized)]);assert!(parse_upstreams(&request).is_err());
    }
}

// Parsing certificates supplies neither an installation context nor an issuer grant.
fn decode_request_roots(texts:&[String])->Result<Vec<Vec<u8>>,Error>{
    use base64::{Engine as _,engine::general_purpose::STANDARD};
    if !(1..=256).contains(&texts.len()){return Err(Error::Binding);}
        let mut roots=Vec::new();let mut total=0usize;let mut seen=BTreeSet::new();let mut store=RootCertStore::empty();
        for text in texts{
            if text.is_empty()||text.len()>CERTIFICATE_LIMIT.div_ceil(3)*4{return Err(Error::Certificate);}
            let root=Zeroizing::new(STANDARD.decode(text).map_err(|_|Error::Certificate)?);
            total=total.checked_add(root.len()).ok_or(Error::Trust)?;
            if root.is_empty()||root.len()>CERTIFICATE_LIMIT||total>1024*1024||STANDARD.encode(&*root)!=*text{return Err(Error::Certificate);}
            ca_key(&root)?;if !seen.insert(digest_hex(&root)){return Err(Error::Document);}
            store.add(CertificateDer::from(root.to_vec())).map_err(|_|Error::Trust)?;roots.push(root.to_vec());
        }
    Ok(roots)
}
pub(in crate::proxy) fn validate_request_roots(texts:&[String])->Result<(),Error>{decode_request_roots(texts).map(|_|())}
