//! Versioned application qualifications carried by the signed catalogue. These
//! records describe requirements; they never prove that an OS process met them.
//! Consumers must bind kind/tool and codecs to compiled identity registries and
//! real OS observations before issuing any capability, Context or inspection.
use serde::{Deserialize,Serialize};
use std::collections::BTreeSet;

pub const MIN_BRIDGE:&str="0.8.0";
pub const BINARY_MIN_BRIDGE:&str="0.9.0";
pub(super) fn present<'de,D:serde::Deserializer<'de>>(input:D)->Result<Option<ProxyApplications>,D::Error>{
    ProxyApplications::deserialize(input).map(Some)
}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyApplications{pub schema:u32,pub applications:Vec<ProxyApplication>}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxyApplication{
    pub id:String,pub kind:ApplicationKind,pub tool:String,pub platform:String,pub signing:ApplicationSigning,
    pub builds:Vec<ApplicationBuild>,pub routes:Vec<ApplicationRoute>,
}
#[derive(Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ApplicationKind{Native,Browser}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationSigning{pub origin:ApplicationOrigin,pub team_id:String,pub identifier:String}
#[derive(Clone,Copy,PartialEq,Eq,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum ApplicationOrigin{DeveloperId,AppStore}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationBuild{
    #[serde(default,deserialize_with="present_string",skip_serializing_if="Option::is_none")]
    pub bundle_version:Option<String>,
    #[serde(default,deserialize_with="present_string",skip_serializing_if="Option::is_none")]
    pub short_version:Option<String>,
    #[serde(default,deserialize_with="present_executable",skip_serializing_if="Option::is_none")]
    pub executable:Option<ExecutableBuild>,
    pub cdhashes:Vec<String>,pub systems:Vec<QualifiedSystem>,
}
/// A signed catalogue's qualification label, not an embedded version observation.
/// The exact OS-observed CodeDirectory hash still identifies the binary build.
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutableBuild{pub version:String}
impl ExecutableBuild{
    pub(crate) fn valid(&self)->bool{
        (1..=64).contains(&self.version.len())&&self.version.as_bytes()[0].is_ascii_alphanumeric()
            &&self.version.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'.'|b'_'|b'-'|b'+'))
    }
}
fn present_string<'de,D:serde::Deserializer<'de>>(input:D)->Result<Option<String>,D::Error>{String::deserialize(input).map(Some)}
fn present_executable<'de,D:serde::Deserializer<'de>>(input:D)->Result<Option<ExecutableBuild>,D::Error>{ExecutableBuild::deserialize(input).map(Some)}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualifiedSystem{pub version:String,pub build:String,pub architecture:SystemArchitecture}
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord,Serialize,Deserialize)]
#[serde(rename_all="snake_case")]
pub enum SystemArchitecture{Arm64,X86_64}
#[derive(Clone,Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationRoute{pub provider:String,pub codec:String,pub codec_revision:u32,pub hosts:Vec<String>}

fn id(text:&str)->bool{
    (1..=64).contains(&text.len())&&text.as_bytes()[0].is_ascii_lowercase()
        &&text.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||matches!(b,b'_'|b'-'))
}
fn version(text:&str)->bool{
    text.len()<=64&&(1..=4).contains(&text.split('.').count())&&text.split('.').all(|part|
        !part.is_empty()&&part.len()<=10&&(part.len()==1||!part.starts_with('0'))
            &&part.bytes().all(|b|b.is_ascii_digit())&&part.parse::<u32>().is_ok())
}
fn signing_id(text:&str)->bool{
    text.contains('.')&&code_identifier(text)
}
fn code_identifier(text:&str)->bool{
    (1..=255).contains(&text.len())&&text.split('.').all(|part|
        !part.is_empty()&&part.as_bytes()[0].is_ascii_alphanumeric()&&part.as_bytes()[part.len()-1].is_ascii_alphanumeric()
        &&part.bytes().all(|b|b.is_ascii_alphanumeric()||matches!(b,b'_'|b'-')))
}
fn browser_tool(text:&str)->bool{matches!(text,"chrome"|"chromium"|"edge"|"brave"|"vivaldi"|"arc"|"firefox"|"safari")}
fn browser_signer(text:&str)->bool{
    ["com.google.Chrome","org.chromium.Chromium","com.microsoft.edgemac","com.brave.Browser","com.vivaldi.Vivaldi",
        "company.thebrowser.Browser","org.mozilla.firefox","org.mozilla.nightly","org.mozilla.firefoxdeveloperedition",
        "com.apple.Safari","com.apple.SafariTechnologyPreview","com.apple.WebKit"].iter()
        .any(|prefix|text==*prefix||text.strip_prefix(prefix).is_some_and(|tail|tail.starts_with('.')))
}
fn browser_binding(tool:&str,text:&str)->bool{
    let prefixes:&[&str]=match tool{
        "chrome"=>&["com.google.Chrome"],"chromium"=>&["org.chromium.Chromium"],"edge"=>&["com.microsoft.edgemac"],
        "brave"=>&["com.brave.Browser"],"vivaldi"=>&["com.vivaldi.Vivaldi"],"arc"=>&["company.thebrowser.Browser"],
        "firefox"=>&["org.mozilla.firefox","org.mozilla.nightly","org.mozilla.firefoxdeveloperedition"],
        "safari"=>&["com.apple.Safari","com.apple.SafariTechnologyPreview","com.apple.WebKit"],_=>&[],
    };
    prefixes.iter().any(|prefix|text==*prefix||text.strip_prefix(prefix).is_some_and(|tail|tail.starts_with('.')))
}
fn host_name(text:&str)->bool{
    let last=text.rsplit('.').next().unwrap_or_default();
    let numeric=last.bytes().all(|b|b.is_ascii_digit())
        ||last.strip_prefix("0x").is_some_and(|part|part.bytes().all(|b|b.is_ascii_hexdigit()));
    crate::domain_ok(text)&&!numeric&&text.parse::<std::net::IpAddr>().is_err()
}
impl ProxyApplications{
    pub(super) fn minimum_bridge(&self)->&'static str{if self.schema==1{MIN_BRIDGE}else{BINARY_MIN_BRIDGE}}
    pub(super) fn validate(&self,providers:&BTreeSet<&str>)->bool{
        if !matches!(self.schema,1|2)||self.applications.len()>32{return false;}
        let(mut ids,mut signers,mut hashes)=(BTreeSet::new(),BTreeSet::new(),BTreeSet::new());
        self.applications.iter().all(|app|{
            let signing=&app.signing;
            if !id(&app.id)||!id(&app.tool)||!ids.insert(&app.id)||app.platform!="macos"
                ||(app.kind==ApplicationKind::Native&&(browser_tool(&app.tool)||browser_signer(&signing.identifier)))
                ||(app.kind==ApplicationKind::Browser&&!browser_binding(&app.tool,&signing.identifier))||signing.identifier.starts_with("ai.milvago.")
                ||signing.team_id.len()!=10||!signing.team_id.bytes().all(|b|b.is_ascii_uppercase()||b.is_ascii_digit())
                ||!code_identifier(&signing.identifier)||!signers.insert((&signing.team_id,&signing.identifier))
                ||!(1..=32).contains(&app.builds.len())||!(1..=8).contains(&app.routes.len()){return false;}
            let(mut versions,mut routes,mut route_hosts)=(BTreeSet::new(),BTreeSet::new(),BTreeSet::new());
            app.builds.iter().all(|build|{
                let build_version=match(&build.bundle_version,&build.short_version,&build.executable){
                    (Some(bundle),Some(short),None)if version(bundle)&&version(short)&&signing_id(&signing.identifier)=>("bundle",bundle.as_str(),short.as_str()),
                    (None,None,Some(binary))if self.schema==2&&app.kind==ApplicationKind::Native&&signing.origin==ApplicationOrigin::DeveloperId&&binary.valid()=>("binary",binary.version.as_str(),""),
                    _=>return false,
                };
                if !versions.insert(build_version)
                    ||!(1..=4).contains(&build.cdhashes.len())||!(1..=16).contains(&build.systems.len()){return false;}
                let mut systems=BTreeSet::new();
                build.cdhashes.iter().all(|hash|hash.len()==40&&hash.bytes().all(|b|b.is_ascii_digit()||(b'a'..=b'f').contains(&b))
                    &&hash.as_bytes().iter().any(|b|*b!=b'0')&&hashes.insert(hash))
                    &&build.systems.iter().all(|system|{
                        let major=system.version.split('.').next().unwrap_or("");
                        version(&system.version)&&(2..=3).contains(&system.version.split('.').count())
                            &&matches!(major,"15"|"26"|"27")&&!(major=="27"&&system.architecture==SystemArchitecture::X86_64)
                            &&(1..=32).contains(&system.build.len())&&system.build.bytes().all(|b|b.is_ascii_alphanumeric())
                            &&systems.insert((&system.version,&system.build,system.architecture))
                    })
            })&&app.routes.iter().all(|route|{
                providers.contains(route.provider.as_str())&&id(&route.codec)&&route.codec_revision==1
                    &&routes.insert((&route.provider,&route.codec))&&(1..=8).contains(&route.hosts.len())
                    &&route.hosts.iter().all(|host|host_name(host)&&route_hosts.insert(host))
            })
        })
    }
}

#[cfg(test)]
mod tests{
    use super::*;
    use serde_json::{Value,json};
    fn fixture()->Value{json!({"schema":1,"applications":[{"id":"fixture-app","kind":"native","tool":"fixture-app","platform":"macos",
        "signing":{"origin":"developer_id","team_id":"AAAAAAAAAA","identifier":"com.example.fixture"},
        "builds":[{"bundle_version":"1.2.3","short_version":"1.2","cdhashes":["11".repeat(20)],
            "systems":[{"version":"27.2","build":"26B123","architecture":"arm64"}]}],
        "routes":[{"provider":"fixture","codec":"fixture-json-v1","codec_revision":1,"hosts":["api.example.test"]}]}]})}
    fn valid(value:Value)->bool{serde_json::from_value::<ProxyApplications>(value).is_ok_and(|x|x.validate(&BTreeSet::from(["fixture"])))}
    fn binary_fixture()->Value{
        let mut value=fixture();value["schema"]=json!(2);value["applications"][0]["signing"]["identifier"]=json!("fixture-cli");
        let build=value["applications"][0]["builds"][0].as_object_mut().unwrap();build.remove("bundle_version");build.remove("short_version");
        build.insert("executable".into(),json!({"version":"1.2.3"}));value
    }
    #[test]fn proxy_catalogue_binary_qualification_has_an_explicit_schema_and_preserves_legacy_bundle_wire(){
        let legacy=fixture();let parsed:ProxyApplications=serde_json::from_value(legacy.clone()).unwrap();assert_eq!(serde_json::to_value(parsed).unwrap(),legacy);
        let binary=binary_fixture();
        assert!(valid(binary.clone()));let parsed:ProxyApplications=serde_json::from_value(binary.clone()).unwrap();assert_eq!(serde_json::to_value(parsed).unwrap(),binary);
    }
    #[test]fn proxy_catalogue_binary_forms_refuse_mixed_null_browser_store_and_unqualified_labels(){
        for(pointer,value)in[("/schema",json!(1)),("/schema",json!(3)),("/applications/0/kind",json!("browser")),
            ("/applications/0/signing/origin",json!("app_store")),("/applications/0/builds/0/executable",Value::Null),
            ("/applications/0/builds/0/executable",json!({"image":"synthetic"})),("/applications/0/builds/0/executable/version",json!(42)),
            ("/applications/0/builds/0/executable/version",json!("")),("/applications/0/builds/0/executable/version",json!("a".repeat(65))),
            ("/applications/0/builds/0/executable/version",json!("1.2\ncommand")),("/applications/0/signing/identifier",json!("fixture\" or true"))]{
            let mut bad=binary_fixture();*bad.pointer_mut(pointer).unwrap()=value;assert!(!valid(bad));
        }
        for field in ["bundle_version","short_version"]{for value in [Value::Null,json!(""),json!("1.2.3")]{
            let mut bad=binary_fixture();bad["applications"][0]["builds"][0][field]=value;assert!(!valid(bad));
        }}
        let mut bad=binary_fixture();bad["applications"][0]["builds"][0]["executable"]["command"]=json!("synthetic");assert!(!valid(bad));
        let raw=serde_json::to_string(&binary_fixture()).unwrap().replace("\"executable\":", "\"executable\":null,\"executable\":");
        assert!(serde_json::from_str::<ProxyApplications>(&raw).is_err());
    }
    #[test]fn proxy_catalogue_binary_and_bundle_version_namespaces_do_not_alias(){
        let mut value=binary_fixture();value["applications"][0]["signing"]["identifier"]=json!("com.example.fixture");
        let mut bundle=fixture()["applications"][0]["builds"][0].clone();bundle["cdhashes"]=json!(["22".repeat(20)]);
        value["applications"][0]["builds"].as_array_mut().unwrap().push(bundle);assert!(valid(value));
        let mut value=binary_fixture();let mut next=value["applications"][0]["builds"][0].clone();next["cdhashes"]=json!(["22".repeat(20)]);
        next["executable"]["version"]=json!("1.2.4-rc.1+fixture");value["applications"][0]["builds"].as_array_mut().unwrap().push(next);assert!(valid(value.clone()));
        value["applications"][0]["builds"][1]["executable"]["version"]=json!("1.2.3");assert!(!valid(value));
        let mut legacy=fixture();legacy["applications"][0]["signing"]["identifier"]=json!("fixture-cli");assert!(!valid(legacy));
    }
    #[test]fn proxy_catalogue_accepts_exact_builds_and_preserves_native_hosts_separately(){
        let value=fixture();assert!(valid(value.clone()));let parsed:ProxyApplications=serde_json::from_value(value.clone()).unwrap();
        assert_eq!(serde_json::to_value(parsed).unwrap(),value);
        for origin in["developer_id","app_store"]{let mut v=fixture();v["applications"][0]["signing"]["origin"]=json!(origin);assert!(valid(v));}
    }
    #[test]fn proxy_catalogue_rejects_unknown_fields_versions_platforms_and_origins(){
        for pointer in["","/applications/0","/applications/0/signing","/applications/0/builds/0","/applications/0/builds/0/systems/0","/applications/0/routes/0"]{
            let mut v=fixture();v.pointer_mut(pointer).unwrap().as_object_mut().unwrap().insert("unknown".into(),json!(1));assert!(!valid(v));
        }
        for(pointer,value)in[("/schema",json!(3)),("/applications/0/platform",json!("linux")),("/applications/0/signing/origin",json!("adhoc")),("/applications/0/routes/0/codec_revision",json!(2))]{
            let mut v=fixture();*v.pointer_mut(pointer).unwrap()=value;assert!(!valid(v));
        }
    }
    #[test]fn proxy_catalogue_refuses_ambiguous_ids_signers_hashes_and_routes(){
        for field in["applications"]{let mut v=fixture();let copy=v[field][0].clone();v[field].as_array_mut().unwrap().push(copy);assert!(!valid(v));}
        for field in["builds","routes"]{let mut v=fixture();let copy=v["applications"][0][field][0].clone();v["applications"][0][field].as_array_mut().unwrap().push(copy);assert!(!valid(v));}
        let mut v=fixture();let mut other=v["applications"][0].clone();other["id"]=json!("other");v["applications"].as_array_mut().unwrap().push(other);assert!(!valid(v));
        let mut v=fixture();let copy=v["applications"][0]["builds"][0]["systems"][0].clone();v["applications"][0]["builds"][0]["systems"].as_array_mut().unwrap().push(copy);assert!(!valid(v));
    }
    #[test]fn proxy_catalogue_refuses_unqualified_systems_wildcards_and_unknown_provider(){
        for(pointer,value)in[("/applications/0/builds/0/systems/0/version",json!("28.0")),("/applications/0/builds/0/systems/0/architecture",json!("x86_64")),
            ("/applications/0/routes/0/provider",json!("unknown")),("/applications/0/routes/0/hosts",json!(["*.example.test"])),("/applications/0/routes/0/hosts",json!(["api.example.test","api.example.test"]))]{
            let mut v=fixture();*v.pointer_mut(pointer).unwrap()=value;assert!(!valid(v));
        }
        for major in["15.0","26.2"]{let mut v=fixture();v["applications"][0]["builds"][0]["systems"][0]["version"]=json!(major);v["applications"][0]["builds"][0]["systems"][0]["architecture"]=json!("x86_64");assert!(valid(v));}
    }
    #[test]fn proxy_catalogue_rejects_missing_empty_malformed_and_oversized_requirements(){
        for pointer in["/applications/0/builds","/applications/0/routes","/applications/0/builds/0/cdhashes","/applications/0/builds/0/systems","/applications/0/routes/0/hosts"]{
            let mut v=fixture();*v.pointer_mut(pointer).unwrap()=json!([]);assert!(!valid(v));
        }
        for(pointer,value)in[("/applications/0/signing/team_id",json!("a".repeat(10))),("/applications/0/signing/identifier",json!("com.example.*")),("/applications/0/id",json!("a".repeat(65))),
            ("/applications/0/builds/0/cdhashes",json!(["00".repeat(20)])),("/applications/0/builds/0/cdhashes",json!(["AA".repeat(20)])),("/applications/0/builds/0/bundle_version",json!("01.2")),
            ("/applications/0/builds/0/short_version",json!("1/2")),("/applications/0/routes/0/hosts",json!(["https://api.example.test"]))]{let mut v=fixture();*v.pointer_mut(pointer).unwrap()=value;assert!(!valid(v));}
        let mut v=fixture();v["applications"]=json!(vec![v["applications"][0].clone();33]);assert!(!valid(v));
    }
    #[test]fn proxy_catalogue_duplicate_json_fields_cannot_be_silently_reinterpreted(){
        let raw=serde_json::to_string(&fixture()).unwrap().replace("\"schema\":1","\"schema\":1,\"schema\":1");
        assert!(serde_json::from_str::<ProxyApplications>(&raw).is_err());
        let mut v=fixture();v["applications"][0]["routes"][0]["hosts"]=json!({"image":"not-text"});assert!(!valid(v));
    }
    #[test]fn proxy_catalogue_browser_and_service_identities_cannot_be_qualified_as_native_tools(){
        for signer in["com.google.Chrome","com.google.Chrome.helper","com.apple.Safari","com.apple.WebKit.Networking","ai.milvago.community.agent"]{
            let mut v=fixture();v["applications"][0]["signing"]["identifier"]=json!(signer);assert!(!valid(v));
        }
        let mut v=fixture();v["applications"][0]["tool"]=json!("safari");assert!(!valid(v.clone()));
        v["applications"][0]["kind"]=json!("browser");assert!(!valid(v.clone()));
        v["applications"][0]["kind"]=json!("browser");v["applications"][0]["signing"]["identifier"]=json!("com.apple.Safari");assert!(valid(v.clone()));
        v["applications"][0]["tool"]=json!("firefox");assert!(!valid(v.clone()));
        v["applications"][0]["tool"]=json!("fixture-app");assert!(!valid(v));
    }
    #[test]fn proxy_catalogue_one_application_host_cannot_select_two_decoders(){
        let mut v=fixture();let mut route=v["applications"][0]["routes"][0].clone();route["codec"]=json!("other-json-v1");
        v["applications"][0]["routes"].as_array_mut().unwrap().push(route);assert!(!valid(v.clone()));
        v["applications"][0]["routes"][1]["hosts"]=json!(["other.example.test"]);assert!(valid(v));
        for host in["192.0.2.1","0x7f.0x1","api.123","api.0x12"]{
            let mut v=fixture();v["applications"][0]["routes"][0]["hosts"]=json!([host]);assert!(!valid(v));
        }
    }
    #[cfg(feature="portable-proxy")]
    #[test]fn proxy_catalogue_host_corpus_matches_the_actual_transport_scope(){
        #[derive(Deserialize)]struct Case{host:String,valid:bool}
        let cases:Vec<Case>=serde_json::from_str(include_str!("../tests/corpus/application-proxy-hosts.json")).unwrap();
        for case in cases{
            let scope=crate::proxy::custody::Scope::new([case.host.clone()]).is_ok();
            assert_eq!(scope,case.valid,"corpus expectation for {:?}",case.host);
            assert_eq!(host_name(&case.host),scope,"qualification versus transport for {:?}",case.host);
        }
    }
}
