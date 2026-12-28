use super::*;
use std::{fs::{self,File,OpenOptions},io::Write,os::{fd::AsRawFd,unix::fs::{PermissionsExt,OpenOptionsExt,symlink}},path::PathBuf,sync::atomic::{AtomicU64,Ordering}};
fn part(bytes:u64,n:u8)->CapturedReviewPart{CapturedReviewPart::new(bytes,&hex(&[n;32])).unwrap()}
fn children(edition:Edition,team:&str,release:&str,source:&str,arches:&[Architecture],hashes:&[&str],bytes:u64)->(ExpectedSafariBundle,ExpectedProviderBundle){
    let name=if edition==Edition::Community{"community"}else{"commercial"};
    let safari=serde_json::to_vec(&serde_json::json!({"schema":1,"edition":name,"release":release,"team_id":team,"agent_cdhashes":hashes})).unwrap();
    let provider=serde_json::to_vec(&serde_json::json!({"schema":1,"edition":name,"release":release,"team_id":team,"agent":{"cdhashes":hashes}})).unwrap();
    (ExpectedSafariBundle::new(edition,team,release,source,arches,part(bytes,1),part(100,2),part(100,3),std::array::from_fn(|i|part(100,4+i as u8)),&safari).unwrap(),
     ExpectedProviderBundle::new(edition,team,release,source,arches,part(bytes,32),part(100,33),part(provider.len()as u64,34),&provider,part(100,35),part(100,36),std::array::from_fn(|i|part(100,37+i as u8))).unwrap())
}
fn expected()->ExpectedApplicationBundle{let(s,p)=children(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],&[&"11".repeat(20)],4096);make(s,p,4096,100,100,100,[100;8]).unwrap()}
fn make(s:ExpectedSafariBundle,p:ExpectedProviderBundle,exe:u64,info:u64,profile:u64,seal:u64,locales:[u64;8])->Result<ExpectedApplicationBundle,Error>{ExpectedApplicationBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],part(exe,41),part(info,42),part(profile,43),part(seal,44),std::array::from_fn(|i|part(locales[i],45+i as u8)),s,p,ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),Architecture::Arm64,[17;20])?)}
fn facts(e:&NativeExpected)->NativeObservation{let mut f=NativeObservation{bytes:e.bytes,sha256:e.sha256,count:e.count,..Default::default()};for i in 0..f.count as usize{f.slices[i]=NativeSlice{cpu:e.cpus[i],algorithm:2,flags:RUNTIME,cdhash:[0x21+i as u8;20]};}f}
fn observations(e:&ExpectedApplicationBundle)->[NativeObservation;3]{[facts(&e.native.application),facts(e.safari.identity_expected()),facts(e.provider.identity_expected())]}
#[test]fn application_role_binary_name_and_c_layout_are_distinct(){let e=expected();assert_eq!(e.native.application.profile,6);assert_eq!(e.name(),"Milvago Community.app");unsafe extern "C"{fn mlv_application_expected_size()->usize;fn mlv_application_safari_offset()->usize;fn mlv_application_provider_offset()->usize;}
    assert_eq!(unsafe{mlv_application_expected_size()},std::mem::size_of::<NativeApplicationExpected>());assert_eq!(unsafe{mlv_application_safari_offset()},std::mem::offset_of!(NativeApplicationExpected,safari));assert_eq!(unsafe{mlv_application_provider_offset()},std::mem::offset_of!(NativeApplicationExpected,provider));
}
#[test]fn application_refuses_each_disagreeing_child_context(){
    for child in 0..2{for which in 0..6{let e=expected();let(s,p)=children(if which==0{Edition::Commercial}else{Edition::Community},if which==1{"BBBBBBBBBB"}else{"AAAAAAAAAA"},if which==2{"9.99.2"}else{"9.99.1"},&if which==3{"22".repeat(32)}else{"11".repeat(32)},if which==4{&[Architecture::Intel64]}else if which==5{&[Architecture::Arm64,Architecture::Intel64]}else{&[Architecture::Arm64]},&[&"11".repeat(20)],4096);
        let(s,p)=if child==0{(s,e.provider)}else{(e.safari,p)};assert_eq!(make(s,p,4096,100,100,100,[100;8]).err(),Some(Error::Expected));}}
}
#[test]fn application_requires_identical_agent_pin_lists_in_both_schemas(){let e=expected();let(_,p)=children(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],&[&"22".repeat(20)],4096);assert_eq!(make(e.safari,p,4096,100,100,100,[100;8]).err(),Some(Error::Expected));}
#[test]fn application_limits_each_own_payload_and_each_child_executable(){
    for which in 0..12{let e=expected();let mut locales=[100;8];if which>=4{locales[which-4]=if which%2==0{65537}else{4097};}assert!(make(e.safari,e.provider,if which==0{67108865}else{4096},if which==1{65537}else{100},if which==2{1048577}else{100},if which==3{2097153}else{100},locales).is_err());}
    for child in 0..2{let e=expected();let(s,p)=children(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],&[&"11".repeat(20)],67108865);assert!(make(if child==0{s}else{e.safari},if child==1{p}else{e.provider},4096,100,100,100,[100;8]).is_err());}
}
#[test]fn application_aggregate_limit_covers_all_three_bundles(){let(s,p)=children(Edition::Community,"AAAAAAAAAA","9.99.1",&"11".repeat(32),&[Architecture::Arm64],&[&"11".repeat(20)],67108864);assert!(make(s,p,4096,100,100,100,[100;8]).is_err());}
#[test]fn application_observation_is_atomic_when_any_role_has_invalid_facts(){let e=expected();for role in 0..3{for which in 0..7{let mut f=observations(&e);match which{0=>f[role].bytes+=1,1=>f[role].sha256[0]^=1,2=>f[role].count=0,3=>f[role].slices[0].cpu=INTEL,4=>f[role].slices[0].algorithm=1,5=>f[role].slices[0].flags|=2,_=>f[role].slices[0].cdhash=[0;20]};assert!(admit_application(&e,f).is_err());}}}
#[test]fn application_observation_binds_every_own_capture_and_typed_children(){let e=expected();let o=admit_application(&e,observations(&e)).unwrap();assert!(o.matches(&e)&&o.safari().matches(&e.safari)&&o.provider().matches(&e.provider));assert_eq!(o.architectures()[0].architecture(),Architecture::Arm64);
    for which in 0..11{let mut changed=e.clone();let p=match which{0=>&mut changed.native.info,1=>&mut changed.native.profile,2=>&mut changed.native.seal,i=>&mut changed.native.locales[i-3]};*p=part(p.bytes(),90);assert!(!o.matches(&changed));}
    let mut changed=e.clone();changed.native.application.sha256[0]^=1;assert!(!o.matches(&changed));
}
#[test]fn application_path_refuses_other_roles_editions_and_relative_roots(){let e=expected();for path in ["relative/Milvago Community.app","/fixture/Milvago Enterprise.app","/fixture/Milvago Review.app","/fixture/Milvago Safari.appex","/fixture/milvago-agent"]{assert_eq!(inspect_application_bundle(&e,Path::new(path)).err(),Some(Error::Expected));}}
#[cfg(not(target_os="macos"))]
#[test]fn application_has_no_non_native_observation_fallback(){assert_eq!(inspect_application_bundle(&expected(),Path::new("/fixture/Milvago Community.app")).err(),Some(Error::Unavailable));}

unsafe extern "C"{fn mlv_application_tree_open(root:i32,edition:u32,app:*mut i32,safari:*mut i32,provider:*mut i32)->i32;fn mlv_application_tree_valid(root:i32,edition:u32,app:*const i32,safari:*const i32,provider:*const i32)->i32;fn mlv_application_tree_close(app:*mut i32,safari:*mut i32,provider:*mut i32)->i32;fn fcntl(fd:i32,command:i32,...)->i32;}
const OWN_DIRS:[&str;13]=["Contents","Contents/MacOS","Contents/Resources","Contents/PlugIns","Contents/Library","Contents/Library/SystemExtensions","Contents/_CodeSignature","Contents/Resources/en.lproj","Contents/Resources/fr.lproj","Contents/Resources/es.lproj","Contents/Resources/pt-BR.lproj","Contents/PlugIns/Milvago Safari.appex","Contents/Library/SystemExtensions/ai.milvago.community.network-proxy.systemextension"];
const SAFARI:&str="Contents/PlugIns/Milvago Safari.appex";
const PROVIDER:&str="Contents/Library/SystemExtensions/ai.milvago.community.network-proxy.systemextension";
struct Fixture{path:PathBuf,files:Vec<String>,dirs:Vec<String>}
struct Held{root:File,app:[i32;25],safari:[i32;7+SAFARI_RESOURCE_COUNT],provider:[i32;17]}
impl Held{fn valid(&self)->bool{unsafe{mlv_application_tree_valid(self.root.as_raw_fd(),0,self.app.as_ptr(),self.safari.as_ptr(),self.provider.as_ptr())==1}}fn close(&mut self)->i32{unsafe{mlv_application_tree_close(self.app.as_mut_ptr(),self.safari.as_mut_ptr(),self.provider.as_mut_ptr())}}fn descriptors(&self)->Vec<i32>{self.app.iter().chain(&self.safari).chain(&self.provider).copied().collect()}}
impl Drop for Held{fn drop(&mut self){let ok=self.close();if !std::thread::panicking(){assert_eq!(ok,1);}}}
impl Fixture{
    fn new()->Self{
        static NEXT:AtomicU64=AtomicU64::new(0);let scratch=PathBuf::from(std::env::var("MILVAGO_IDENTITY_TEST_SCRATCH").unwrap());let tmp=PathBuf::from(std::env::var("TMPDIR").unwrap());assert!(scratch.is_absolute()&&scratch.file_name()==Some(std::ffi::OsStr::new("scratch"))&&tmp.starts_with(&scratch));let path=tmp.join(format!("application-tree-{}-{}",std::process::id(),NEXT.fetch_add(1,Ordering::Relaxed)));
        let mut dirs=OWN_DIRS.iter().map(|p|p.to_string()).collect::<Vec<_>>();for root in [SAFARI,PROVIDER]{for p in ["Contents","Contents/MacOS","Contents/Resources","Contents/_CodeSignature"]{dirs.push(format!("{root}/{p}"));}}
        for locale in ["en","fr","es","pt-BR"]{dirs.push(format!("{PROVIDER}/Contents/Resources/{locale}.lproj"));}
        let mut files=["Contents/Info.plist","Contents/MacOS/milvago-safari-app","Contents/embedded.provisionprofile","Contents/_CodeSignature/CodeResources"].iter().map(|p|p.to_string()).collect::<Vec<_>>();
        for locale in ["en","fr","es","pt-BR"]{for name in ["Localizable.strings","InfoPlist.strings"]{files.push(format!("Contents/Resources/{locale}.lproj/{name}"));}}
        for p in ["Contents/Info.plist","Contents/MacOS/milvago-safari-extension","Contents/_CodeSignature/CodeResources"]{files.push(format!("{SAFARI}/{p}"));}for name in SAFARI_RESOURCES{files.push(format!("{SAFARI}/Contents/Resources/{name}"));}
        for p in ["Contents/Info.plist","Contents/MacOS/milvago-network-proxy","Contents/Resources/milvago-agent-pins.json","Contents/embedded.provisionprofile","Contents/_CodeSignature/CodeResources"]{files.push(format!("{PROVIDER}/{p}"));}for locale in ["en","fr","es","pt-BR"]{files.push(format!("{PROVIDER}/Contents/Resources/{locale}.lproj/InfoPlist.strings"));}
        fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();for dir in &dirs{fs::create_dir(path.join(dir)).unwrap();fs::set_permissions(path.join(dir),fs::Permissions::from_mode(0o700)).unwrap();}let f=Self{path,files,dirs};for name in &f.files{f.write(name);}f
    }
    fn write(&self,name:&str){let mut f=OpenOptions::new().create_new(true).write(true).mode(0o600).open(self.path.join(name)).unwrap();f.write_all(b"synthetic capture").unwrap();}
    fn open(&self)->(Held,bool){let root=File::open(&self.path).unwrap();let mut h=Held{root,app:[-1;25],safari:[-1;7+SAFARI_RESOURCE_COUNT],provider:[-1;17]};let ok=unsafe{mlv_application_tree_open(h.root.as_raw_fd(),0,h.app.as_mut_ptr(),h.safari.as_mut_ptr(),h.provider.as_mut_ptr())==1};(h,ok)}
}
impl Drop for Fixture{fn drop(&mut self){fs::remove_dir_all(&self.path).unwrap();}}
#[test]fn application_inventory_retains_every_distinct_node_and_file(){let f=Fixture::new();assert_eq!(f.files.len(),24+SAFARI_RESOURCE_COUNT);let(h,ok)=f.open();assert!(ok&&h.valid());let mut fds=h.descriptors();assert_eq!(fds.len(),49+SAFARI_RESOURCE_COUNT);assert!(fds.iter().all(|fd|*fd>=0));fds.sort_unstable();fds.dedup();assert_eq!(fds.len(),49+SAFARI_RESOURCE_COUNT);assert!(h.safari[6+SAFARI_RESOURCE_COUNT]>=0&&h.provider[16]>=0);}
#[test]fn application_inventory_refuses_each_missing_payload_and_restores_positive(){let f=Fixture::new();for name in &f.files{fs::remove_file(f.path.join(name)).unwrap();let(_,ok)=f.open();assert!(!ok,"{name}");f.write(name);let(h,ok)=f.open();assert!(ok&&h.valid(),"{name}");}}
#[test]fn application_inventory_refuses_extras_in_every_directory_and_child(){let f=Fixture::new();for dir in std::iter::once("").chain(f.dirs.iter().map(String::as_str)){let name=format!("{dir}{}extra",if dir.is_empty(){""}else{"/"});f.write(&name);let(_,ok)=f.open();assert!(!ok,"{dir}");fs::remove_file(f.path.join(name)).unwrap();}let(h,ok)=f.open();assert!(ok&&h.valid());}
#[test]fn application_inventory_refuses_each_missing_directory(){for dir in OWN_DIRS{let f=Fixture::new();fs::remove_dir_all(f.path.join(dir)).unwrap();let(_,ok)=f.open();assert!(!ok,"{dir}");}}
#[test]fn application_inventory_refuses_own_and_cross_child_links_and_wrong_modes(){for kind in 0..5{let f=Fixture::new();let path=f.path.join("Contents/embedded.provisionprofile");match kind{0=>{fs::remove_file(&path).unwrap();symlink("Info.plist",&path).unwrap();},1=>{fs::remove_file(&path).unwrap();fs::hard_link(f.path.join(format!("{PROVIDER}/Contents/embedded.provisionprofile")),&path).unwrap();},2=>fs::set_permissions(path,fs::Permissions::from_mode(0o644)).unwrap(),3=>fs::set_permissions(f.path.join(SAFARI),fs::Permissions::from_mode(0o755)).unwrap(),_=>fs::set_permissions(f.path.join("Contents/Library"),fs::Permissions::from_mode(0o755)).unwrap()};let(_,ok)=f.open();assert!(!ok);}}
#[test]fn application_inventory_bounds_each_payload_and_the_three_executable_total(){for which in 0..4{let f=Fixture::new();let names=if which==3{vec!["Contents/MacOS/milvago-safari-app".to_owned(),format!("{SAFARI}/Contents/MacOS/milvago-safari-extension"),format!("{PROVIDER}/Contents/MacOS/milvago-network-proxy")]}else{vec![if which==0{"Contents/embedded.provisionprofile".to_owned()}else{format!("{SAFARI}/Contents/MacOS/milvago-safari-extension")}]};for name in names{File::options().write(true).open(f.path.join(name)).unwrap().set_len(if which==0{1048577}else if which==1{0}else if which==2{67108865}else{67108864}).unwrap();}let(_,ok)=f.open();assert!(!ok);}}
#[test]fn application_retained_descriptors_detect_replacement_in_all_three_roles(){for name in ["Contents/Resources/pt-BR.lproj/InfoPlist.strings".to_owned(),format!("{SAFARI}/Contents/Resources/Inter-OFL.txt"),format!("{PROVIDER}/Contents/_CodeSignature/CodeResources")]{let f=Fixture::new();let(h,ok)=f.open();assert!(ok&&h.valid());fs::remove_file(f.path.join(&name)).unwrap();f.write(&name);assert!(!h.valid());}}
#[test]fn application_partial_open_closes_every_owned_fd_without_closing_root(){let f=Fixture::new();fs::remove_file(f.path.join(format!("{PROVIDER}/Contents/_CodeSignature/CodeResources"))).unwrap();let(mut h,ok)=f.open();assert!(!ok);let fds=h.descriptors();assert!(fds.iter().filter(|fd|**fd>=0).count()>60);assert_eq!(h.close(),1);assert!(h.descriptors().iter().all(|fd|*fd<0));for fd in fds.into_iter().filter(|fd|*fd>=0){assert_eq!(unsafe{fcntl(fd,1)},-1);}assert!(unsafe{fcntl(h.root.as_raw_fd(),1)}>=0);}
#[test]fn application_child_fd_alias_is_rejected_and_child_root_is_owned_once(){let f=Fixture::new();let(mut h,ok)=f.open();assert!(ok&&h.valid());let original=h.provider[16];h.provider[16]=h.safari[6+SAFARI_RESOURCE_COUNT];assert!(!h.valid());h.provider[16]=original;assert!(h.valid());let roots=[h.app[23],h.app[24]];assert_eq!(h.close(),1);for fd in roots{assert_eq!(unsafe{fcntl(fd,1)},-1);}assert_eq!(h.close(),1);}

fn unsigned(e:&ExpectedApplicationBundle)->ExpectedUnsignedApplicationBundle{
    let s=super::super::safari::admit_safari(&e.safari,facts(e.safari.identity_expected())).unwrap();let p=super::super::provider::admit_provider(&e.provider,facts(e.provider.identity_expected())).unwrap();
    ExpectedUnsignedApplicationBundle::new(part(1024,61),e.native.info.clone(),e.native.profile.clone(),e.native.locales.clone(),ExpectedUnsignedSafariBundle::new(part(1024,62),s.info().clone(),s.resources().clone()).unwrap(),ExpectedUnsignedProviderBundle::new(part(1024,63),p.info().clone(),p.pins().clone(),p.provisioning_profile().clone(),p.locales().clone()).unwrap()).unwrap()
}
#[test]fn application_unsigned_c_abi_and_capture_types_are_bounded(){let e=expected();let u=unsigned(&e);assert_eq!(u.executable().bytes(),1024);unsafe extern "C"{fn mlv_application_unsigned_size()->usize;fn mlv_application_unsigned_safari_offset()->usize;fn mlv_application_unsigned_provider_offset()->usize;}
    assert_eq!(unsafe{mlv_application_unsigned_size()},std::mem::size_of::<ExpectedUnsignedApplicationBundle>());assert_eq!(unsafe{mlv_application_unsigned_safari_offset()},std::mem::offset_of!(ExpectedUnsignedApplicationBundle,safari));assert_eq!(unsafe{mlv_application_unsigned_provider_offset()},std::mem::offset_of!(ExpectedUnsignedApplicationBundle,provider));
}
#[test]fn application_unsigned_limits_all_own_payload_classes_and_total(){let e=expected();let u=unsigned(&e);
    for which in 0..12{let mut locales=[100;8];if which>=4{locales[which-4]=if which%2==0{65537}else{4097};}assert!(ExpectedUnsignedApplicationBundle::new(part(if which==0{63}else if which==1{67108865}else{1024},61),part(if which==2{65537}else{100},42),part(if which==3{1048577}else{100},43),std::array::from_fn(|i|part(locales[i],45+i as u8)),u.safari.clone(),u.provider.clone()).is_err());}
    let s=ExpectedUnsignedSafariBundle::new(part(67108864,61),u.safari.info().clone(),u.safari.resources().clone()).unwrap();let p=ExpectedUnsignedProviderBundle::new(part(67108864,62),u.provider.info().clone(),u.provider.pins().clone(),u.provider.provisioning_profile().clone(),u.provider.locales().clone()).unwrap();assert!(ExpectedUnsignedApplicationBundle::new(u.executable.clone(),u.info.clone(),u.profile.clone(),u.locales.clone(),s,p).is_err());
    for role in 0..2{let s=ExpectedUnsignedSafariBundle::new(part(if role==0{67108865}else{1024},61),u.safari.info().clone(),u.safari.resources().clone()).unwrap();let p=ExpectedUnsignedProviderBundle::new(part(if role==1{67108865}else{1024},62),u.provider.info().clone(),u.provider.pins().clone(),u.provider.provisioning_profile().clone(),u.provider.locales().clone()).unwrap();assert!(ExpectedUnsignedApplicationBundle::new(u.executable.clone(),u.info.clone(),u.profile.clone(),u.locales.clone(),s,p).is_err());}
}
#[test]fn application_build_refuses_each_changed_nonexecutable_capture(){
    const RESOURCES_END:usize=10+SAFARI_RESOURCE_COUNT;const PROVIDER:usize=RESOURCES_END+1;const PROVIDER_PINS:usize=PROVIDER+1;const PROVIDER_LOCALES:usize=PROVIDER+2;const PROVIDER_PROFILE:usize=PROVIDER+6;
    let e=expected();let u=unsigned(&e);assert!(u.compatible(&e));
    for which in 0..18+SAFARI_RESOURCE_COUNT{let mut changed=u.clone();match which{
        0=>changed.info=part(changed.info.bytes(),90),1=>changed.profile=part(changed.profile.bytes(),90),2..=9=>{let i=which-2;changed.locales[i]=part(changed.locales[i].bytes(),90);},
        10..=RESOURCES_END=>{let mut info=changed.safari.info().clone();let mut resources=changed.safari.resources().clone();let p=if which==10{&mut info}else{&mut resources[which-11]};*p=part(p.bytes(),90);changed.safari=ExpectedUnsignedSafariBundle::new(changed.safari.executable().clone(),info,resources).unwrap();},
        _=>{let mut info=changed.provider.info().clone();let mut pins=changed.provider.pins().clone();let mut profile=changed.provider.provisioning_profile().clone();let mut locales=changed.provider.locales().clone();let p=match which{PROVIDER=>&mut info,PROVIDER_PINS=>&mut pins,PROVIDER_LOCALES..PROVIDER_PROFILE=>&mut locales[which-PROVIDER_LOCALES],_=>&mut profile};*p=part(p.bytes(),90);changed.provider=ExpectedUnsignedProviderBundle::new(changed.provider.executable().clone(),info,pins,profile,locales).unwrap();},
    }assert!(!changed.compatible(&e),"{which}");assert_eq!(inspect_application_bundle_build(&e,&changed,Path::new("/input/Milvago Community.app"),Path::new("/signed/Milvago Community.app")).err(),Some(Error::Expected));}
}
#[test]fn application_build_requires_smaller_unsigned_executables_and_one_thin_architecture(){let e=expected();let u=unsigned(&e);for role in 0..3{let mut changed=u.clone();match role{0=>changed.executable=part(e.native.application.bytes,61),1=>changed.safari=ExpectedUnsignedSafariBundle::new(part(e.safari.identity_expected().bytes,62),changed.safari.info().clone(),changed.safari.resources().clone()).unwrap(),_=>changed.provider=ExpectedUnsignedProviderBundle::new(part(e.provider.identity_expected().bytes,63),changed.provider.info().clone(),changed.provider.pins().clone(),changed.provider.provisioning_profile().clone(),changed.provider.locales().clone()).unwrap()};assert!(!changed.compatible(&e));}
    let mut fat=e.clone();fat.native.application.count=2;fat.native.application.cpus[1]=INTEL;assert!(!u.compatible(&fat));
}
#[test]fn application_build_typed_observation_binds_both_captures_atomically(){let e=expected();let u=unsigned(&e);let o=admit_application_build(&e,&u,observations(&e)).unwrap();assert!(o.matches(&e,&u)&&o.signed().matches(&e));assert_eq!(o.unsigned(),&u);let mut changed=u.clone();changed.executable=part(1024,90);assert!(!o.matches(&e,&changed));for role in 0..3{let mut f=observations(&e);f[role].slices[0].cdhash=[0;20];assert!(admit_application_build(&e,&u,f).is_err());}}
#[test]fn application_build_refuses_path_aliases_other_editions_and_roles(){let e=expected();let u=unsigned(&e);let a=Path::new("/input/Milvago Community.app");let b=Path::new("/signed/Milvago Community.app");assert_eq!(inspect_application_bundle_build(&e,&u,a,a).err(),Some(Error::Expected));for p in ["relative/Milvago Community.app","/input/Milvago Enterprise.app","/input/Milvago Review.app","/input/Milvago Safari.appex"]{assert_eq!(inspect_application_bundle_build(&e,&u,Path::new(p),b).err(),Some(Error::Expected));assert_eq!(inspect_application_bundle_build(&e,&u,a,Path::new(p)).err(),Some(Error::Expected));}
    #[cfg(not(target_os="macos"))]assert_eq!(inspect_application_bundle_build(&e,&u,a,b).err(),Some(Error::Unavailable));
}
unsafe extern "C"{fn mlv_application_unsigned_tree_open(root:i32,edition:u32,app:*mut i32,safari:*mut i32,provider:*mut i32)->i32;fn mlv_application_unsigned_tree_valid(root:i32,edition:u32,app:*const i32,safari:*const i32,provider:*const i32)->i32;}
impl Fixture{
    fn unsigned()->Self{let mut f=Self::new();for root in ["".to_owned(),format!("{SAFARI}/"),format!("{PROVIDER}/")]{let directory=format!("{root}Contents/_CodeSignature");let file=format!("{directory}/CodeResources");fs::remove_file(f.path.join(&file)).unwrap();fs::remove_dir(f.path.join(&directory)).unwrap();f.files.retain(|p|p!=&file);f.dirs.retain(|p|p!=&directory);}f}
    fn open_unsigned(&self)->(Held,bool){let root=File::open(&self.path).unwrap();let mut h=Held{root,app:[-1;25],safari:[-1;7+SAFARI_RESOURCE_COUNT],provider:[-1;17]};let ok=unsafe{mlv_application_unsigned_tree_open(h.root.as_raw_fd(),0,h.app.as_mut_ptr(),h.safari.as_mut_ptr(),h.provider.as_mut_ptr())==1};(h,ok)}
}
impl Held{fn valid_unsigned(&self)->bool{unsafe{mlv_application_unsigned_tree_valid(self.root.as_raw_fd(),0,self.app.as_ptr(),self.safari.as_ptr(),self.provider.as_ptr())==1}}}

#[cfg(not(target_os="macos"))]
mod delivery_tree_tests{
    use super::*;
    unsafe extern "C"{
        fn mlv_application_delivery_fixture_open(root:i32,edition:u32,fds:*mut i32,installed:u32)->i32;
        fn mlv_application_delivery_fixture_valid(root:i32,edition:u32,fds:*const i32,installed:u32)->i32;
        fn mlv_application_source_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;
        fn mlv_application_installed_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;
        fn mlv_application_delivery_tree_close(fds:*mut i32)->i32;
    }
    fn fixture()->Fixture{let mut f=Fixture::new();f.write("Contents/CodeResources");f.files.push("Contents/CodeResources".into());f}
    struct DeliveryHeld{root:File,fds:[i32;50+SAFARI_RESOURCE_COUNT],installed:u32}
    impl DeliveryHeld{
        fn valid(&self)->bool{unsafe{mlv_application_delivery_fixture_valid(self.root.as_raw_fd(),0,self.fds.as_ptr(),self.installed)==1}}
        fn close(&mut self)->i32{unsafe{mlv_application_delivery_tree_close(self.fds.as_mut_ptr())}}
    }
    impl Drop for DeliveryHeld{fn drop(&mut self){let ok=self.close();if !std::thread::panicking(){assert_eq!(ok,1);}}}
    fn open(f:&Fixture,installed:u32)->(DeliveryHeld,bool){let root=File::open(&f.path).unwrap();let mut held=DeliveryHeld{root,fds:[-1;50+SAFARI_RESOURCE_COUNT],installed};let ok=unsafe{mlv_application_delivery_fixture_open(held.root.as_raw_fd(),0,held.fds.as_mut_ptr(),installed)}==1;(held,ok)}
    fn modes(f:&Fixture,installed:u32){
        fs::set_permissions(&f.path,fs::Permissions::from_mode(if installed==1{0o755}else{0o700})).unwrap();
        for name in &f.dirs{fs::set_permissions(f.path.join(name),fs::Permissions::from_mode(if installed==1{0o755}else{0o700})).unwrap();}
        for name in &f.files{restore_mode(f,name,installed);}
    }
    fn restore_mode(f:&Fixture,name:&str,installed:u32){let exe=name.ends_with("/milvago-safari-app")||name.ends_with("/milvago-safari-extension")||name.ends_with("/milvago-network-proxy");fs::set_permissions(f.path.join(name),fs::Permissions::from_mode(if installed==0{0o600}else if exe{0o755}else{0o644})).unwrap();}
    #[test]fn application_delivery_tree_retains_all_78_descendants_with_separate_source_and_public_modes(){
        let f=fixture();for installed in [0,1]{modes(&f,installed);let(h,ok)=open(&f,installed);assert!(ok&&h.valid());assert_eq!(h.fds.iter().filter(|fd|**fd>=0).count(),50+SAFARI_RESOURCE_COUNT);
            // This portable fixture substitutes ownership only. The real
            // operational entry points continue to refuse its non-Root UID.
            assert_eq!(unsafe{mlv_application_source_tree_valid(h.root.as_raw_fd(),0,h.fds.as_ptr())},0);assert_eq!(unsafe{mlv_application_installed_tree_valid(h.root.as_raw_fd(),0,h.fds.as_ptr())},0);
            assert_eq!(unsafe{mlv_application_delivery_fixture_valid(h.root.as_raw_fd(),0,h.fds.as_ptr(),1-installed)},0);
        }
    }
    #[test]fn application_delivery_staged_public_descendants_remain_hidden_and_never_admit_as_source_or_installed(){
        let f=fixture();modes(&f,1);fs::set_permissions(&f.path,fs::Permissions::from_mode(0o700)).unwrap();let(h,ok)=open(&f,2);assert!(ok&&h.valid());
        for mode in [0,1]{assert_eq!(unsafe{mlv_application_delivery_fixture_valid(h.root.as_raw_fd(),0,h.fds.as_ptr(),mode)},0);}
        let(_,factory)=f.open();assert!(!factory);fs::set_permissions(&f.path,fs::Permissions::from_mode(0o755)).unwrap();assert!(!h.valid());let(public,ok)=open(&f,1);assert!(ok&&public.valid());
    }
    #[test]fn application_delivery_tree_refuses_every_missing_file_and_each_directory_extra(){
        let f=fixture();for installed in [0,1]{modes(&f,installed);
            for name in &f.files{fs::remove_file(f.path.join(name)).unwrap();let(_,ok)=open(&f,installed);assert!(!ok,"{name}");f.write(name);restore_mode(&f,name,installed);}
            for dir in std::iter::once("").chain(f.dirs.iter().map(String::as_str)){let name=format!("{dir}{}extra",if dir.is_empty(){""}else{"/"});f.write(&name);let(_,ok)=open(&f,installed);assert!(!ok);fs::remove_file(f.path.join(name)).unwrap();}
            let(h,ok)=open(&f,installed);assert!(ok&&h.valid());
        }
    }
    #[test]fn application_delivery_tree_refuses_each_wrong_permission_and_executable_without_execute_bits(){
        let f=fixture();for installed in [0,1]{modes(&f,installed);
            if installed==1{for name in ["Contents/MacOS/milvago-safari-app".to_owned(),format!("{SAFARI}/Contents/MacOS/milvago-safari-extension"),format!("{PROVIDER}/Contents/MacOS/milvago-network-proxy")]{
                let(h,ok)=open(&f,installed);assert!(ok&&h.valid());drop(h);
                fs::set_permissions(f.path.join(&name),fs::Permissions::from_mode(0o644)).unwrap();let(_,ok)=open(&f,installed);assert!(!ok,"{name}");restore_mode(&f,&name,installed);
                let(h,ok)=open(&f,installed);assert!(ok&&h.valid());
            }}
            for name in &f.files{let p=f.path.join(name);fs::set_permissions(&p,fs::Permissions::from_mode(if installed==0{0o644}else{0o600})).unwrap();let(_,ok)=open(&f,installed);assert!(!ok,"{name}");restore_mode(&f,name,installed);}
            for name in &f.dirs{let p=f.path.join(name);fs::set_permissions(&p,fs::Permissions::from_mode(0o777)).unwrap();let(_,ok)=open(&f,installed);assert!(!ok);fs::set_permissions(&p,fs::Permissions::from_mode(if installed==0{0o700}else{0o755})).unwrap();}
            let(h,ok)=open(&f,installed);assert!(ok&&h.valid());
        }
    }
    #[test]fn application_delivery_tree_detects_retained_high_index_replacements_and_cross_tree_links(){
        for installed in [0,1]{for name in ["Contents/Resources/pt-BR.lproj/InfoPlist.strings".to_owned(),format!("{SAFARI}/Contents/Resources/Inter-OFL.txt"),format!("{PROVIDER}/Contents/embedded.provisionprofile")]{let f=fixture();modes(&f,installed);let(h,ok)=open(&f,installed);assert!(ok&&h.valid());fs::remove_file(f.path.join(&name)).unwrap();f.write(&name);restore_mode(&f,&name,installed);assert!(!h.valid());}
            let f=fixture();modes(&f,installed);let a=f.path.join("Contents/Info.plist");let b=f.path.join(format!("{SAFARI}/Contents/Info.plist"));fs::remove_file(&b).unwrap();fs::hard_link(&a,&b).unwrap();let(_,ok)=open(&f,installed);assert!(!ok);
        }
    }
    #[test]fn application_delivery_tree_refuses_symlinks_and_fifo_without_blocking(){
        unsafe extern "C"{fn mkfifo(path:*const std::ffi::c_char,mode:u32)->i32;}
        for installed in [0,1]{let f=fixture();modes(&f,installed);let name=&f.files[f.files.len()-1];let p=f.path.join(name);fs::remove_file(&p).unwrap();symlink("/dev/null",&p).unwrap();let(_,ok)=open(&f,installed);assert!(!ok);fs::remove_file(&p).unwrap();let path=std::ffi::CString::new(p.to_str().unwrap()).unwrap();assert_eq!(unsafe{mkfifo(path.as_ptr(),0o600)},0);let(_,ok)=open(&f,installed);assert!(!ok);fs::remove_file(&p).unwrap();}
    }
    #[test]fn application_delivery_partial_close_consumes_every_owned_descriptor_and_preserves_borrowed_root(){
        let f=fixture();fs::remove_file(f.path.join(format!("{PROVIDER}/Contents/embedded.provisionprofile"))).unwrap();let(mut h,ok)=open(&f,0);assert!(!ok);let fds=h.fds;assert!(fds.iter().filter(|fd|**fd>=0).count()>70);assert_eq!(h.close(),1);assert!(h.fds.iter().all(|fd|*fd<0));for fd in fds.into_iter().filter(|fd|*fd>=0){assert_eq!(unsafe{fcntl(fd,1)},-1);}assert!(unsafe{fcntl(h.root.as_raw_fd(),1)}>=0);
    }
}
#[test]fn application_unsigned_inventory_retains_every_unsigned_node_and_file(){let f=Fixture::unsigned();assert_eq!(f.files.len(),21+SAFARI_RESOURCE_COUNT);let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());assert!(!h.valid());assert_eq!(h.descriptors().iter().filter(|fd|**fd>=0).count(),43+SAFARI_RESOURCE_COUNT);assert_eq!((h.app[6],h.app[14],h.safari[3],h.safari[6+SAFARI_RESOURCE_COUNT],h.provider[3],h.provider[16]),(-1,-1,-1,-1,-1,-1));}
#[test]fn application_unsigned_inventory_refuses_each_missing_file_and_any_signature_tree(){let f=Fixture::unsigned();for name in &f.files{fs::remove_file(f.path.join(name)).unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);f.write(name);let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());}
    for root in ["".to_owned(),format!("{SAFARI}/"),format!("{PROVIDER}/")]{let p=f.path.join(format!("{root}Contents/_CodeSignature"));fs::create_dir(&p).unwrap();fs::set_permissions(&p,fs::Permissions::from_mode(0o700)).unwrap();let(_,ok)=f.open_unsigned();assert!(!ok);fs::remove_dir(p).unwrap();}let signed=Fixture::new();let(_,ok)=signed.open_unsigned();assert!(!ok);
}
#[test]fn application_unsigned_inventory_refuses_extras_in_each_directory(){let f=Fixture::unsigned();for dir in std::iter::once("").chain(f.dirs.iter().map(String::as_str)){let name=format!("{dir}{}extra",if dir.is_empty(){""}else{"/"});f.write(&name);let(_,ok)=f.open_unsigned();assert!(!ok);fs::remove_file(f.path.join(name)).unwrap();}let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());}
#[test]fn application_unsigned_retained_nodes_detect_high_index_replacements(){for name in ["Contents/Resources/pt-BR.lproj/InfoPlist.strings".to_owned(),format!("{SAFARI}/Contents/Resources/Inter-OFL.txt"),format!("{PROVIDER}/Contents/embedded.provisionprofile")]{let f=Fixture::unsigned();let(h,ok)=f.open_unsigned();assert!(ok&&h.valid_unsigned());fs::remove_file(f.path.join(&name)).unwrap();f.write(&name);assert!(!h.valid_unsigned());}}
#[test]fn application_unsigned_partial_close_consumes_only_its_owned_descriptors(){let f=Fixture::unsigned();fs::remove_file(f.path.join(format!("{PROVIDER}/Contents/embedded.provisionprofile"))).unwrap();let(mut h,ok)=f.open_unsigned();assert!(!ok);let fds=h.descriptors();assert!(fds.iter().filter(|fd|**fd>=0).count()>60);assert_eq!(h.close(),1);assert!(h.descriptors().iter().all(|fd|*fd<0));for fd in fds.into_iter().filter(|fd|*fd>=0){assert_eq!(unsafe{fcntl(fd,1)},-1);}assert!(unsafe{fcntl(h.root.as_raw_fd(),1)}>=0);}

#[test]fn application_selected_agent_expectation_is_context_bound_thin_and_member_without_cpu_index(){
    let source="11".repeat(32);
    let make_selected=|arches:&[Architecture],pins:ExpectedApplicationAgentPins|{
        let(s,p)=children(Edition::Community,"AAAAAAAAAA","9.99.1",&source,arches,&[&"11".repeat(20),&"22".repeat(20)],4096);
        ExpectedApplicationBundle::new(Edition::Community,"AAAAAAAAAA","9.99.1",&source,arches,part(4096,41),part(100,42),part(100,43),part(100,44),std::array::from_fn(|i|part(100,45+i as u8)),s,p,pins)
    };
    for selected in [17,34]{let pins=ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&source,Architecture::Arm64,[selected;20]).unwrap();let e=make_selected(&[Architecture::Arm64],pins.clone()).unwrap();assert_eq!(e.native.root_agent_pins,*pins.encoded());assert_eq!(admit_application(&e,observations(&e)).unwrap().root_agent_pins(),&pins);}
    for which in 0..6{let pins=ExpectedApplicationAgentPins::new(if which==0{Edition::Commercial}else{Edition::Community},if which==1{"BBBBBBBBBB"}else{"AAAAAAAAAA"},if which==2{"9.99.2"}else{"9.99.1"},&if which==3{"22".repeat(32)}else{source.clone()},if which==4{Architecture::Intel64}else{Architecture::Arm64},[if which==5{55}else{17};20]).unwrap();assert!(make_selected(&[Architecture::Arm64],pins).is_err());}
    let pins=ExpectedApplicationAgentPins::new(Edition::Community,"AAAAAAAAAA","9.99.1",&source,Architecture::Arm64,[17;20]).unwrap();assert_eq!(make_selected(&[Architecture::Arm64,Architecture::Intel64],pins).err(),Some(Error::Architecture));
}
