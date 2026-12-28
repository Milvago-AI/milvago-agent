// Dummy bytes never run. The real Root copier, binding and C closed topology
// execute here. Apple signatures, APFS anchors and immutable flags are explicit
// Linux-only stand-ins, never native Apple-positive evidence.
use milvago_macos_artifact_identity::{ApplicationFile,ExpectedInstalledApplication};
use sha2::Digest;
unsafe extern "C"{fn mlv_application_source_tree_open(root:i32,edition:u32,fds:*mut i32)->i32;fn mlv_application_source_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;fn mlv_application_delivery_tree_close(fds:*mut i32)->i32;fn mlv_application_staged_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;fn mlv_application_installed_tree_valid(root:i32,edition:u32,fds:*const i32)->i32;}
fn ab_edition()->u32{u32::from(crate::extension_update::EDITION!="community")}
fn ab_name()->&'static str{if ab_edition()==0{"Milvago Community.app"}else{"Milvago Enterprise.app"}}
fn ab_parent(f:&Fixture)->std::path::PathBuf{f.path().join("Applications")}
fn ab_stage(f:&Fixture)->std::path::PathBuf{ab_parent(f).join(format!(".milvago-{}-application.pending",crate::extension_update::EDITION))}
fn ab_bundle(f:&Fixture)->std::path::PathBuf{ab_parent(f).join(ab_name())}
fn ab_source(f:&Fixture)->std::path::PathBuf{f.installation().join("application-source").join(ab_name())}
fn ab_intent(f:&Fixture)->std::path::PathBuf{f.installation().join("application-bundle.intent.json")}
fn ab_complete(f:&Fixture)->std::path::PathBuf{f.installation().join("application-bundle.complete.json")}
fn ab_apps(f:&Fixture)->files::application_bundle::Applications{files::application_bundle::Applications::fixture(&ab_parent(f)).unwrap()}
fn ab_make_parent(f:&Fixture){
    let path=ab_parent(f);fs::create_dir(&path).unwrap();let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),0,80)},0);fs::set_permissions(path,fs::Permissions::from_mode(0o775)).unwrap();
}
fn ab_seed_expected()->ExpectedInstalledApplication{
    use milvago_macos_artifact_identity::{Edition,Architecture,CapturedReviewPart};
    let parts=milvago_macos_artifact_identity::APPLICATION_EXECUTABLES.map(|i|CapturedReviewPart::new(4096,&crate::sha256_hex(&vec![30+i as u8;4096])).unwrap());
    ExpectedInstalledApplication::new(if ab_edition()==0{Edition::Community}else{Edition::Commercial},"AAAAAAAAAA",env!("CARGO_PKG_VERSION"),&"11".repeat(32),Architecture::Arm64,parts,[[7;20],[11;20]],[[12;20],[13;20],[10;20]],[7;20]).unwrap()
}
fn ab_expiry(f:&Fixture,seconds:i64){
    use ed25519_dalek::Signer;
    let path=f.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();let mut request:serde_json::Value=serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(request["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();assert_eq!(manifest["schema"],2);
    manifest["expires_at"]=serde_json::json!((milvago_browser_agent::Timestamp::now()+time::Duration::seconds(seconds)).rfc3339_seconds());let payload=serde_json::to_vec(&manifest).unwrap();let mut message=b"milvago.macos-runtime-release.v2\0".to_vec();message.extend_from_slice(&payload);let key=ed25519_dalek::SigningKey::from_bytes(&[42;32]);request["release_manifest"]["payload"]=STANDARD.encode(&payload).into();request["release_manifest"]["signature"]=STANDARD.encode(key.sign(&message).to_bytes()).into();intent["release_request"]=serde_json::to_string(&request).unwrap().into();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();
}
fn ab_fixture()->Fixture{
    use ed25519_dalek::Signer;
    let f=rb_fixture();ab_make_parent(&f);let expected=ab_seed_expected();let root=ab_source(&f);fs::create_dir(root.parent().unwrap()).unwrap();fs::set_permissions(root.parent().unwrap(),fs::Permissions::from_mode(0o700)).unwrap();fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    let mut paths:Vec<std::path::PathBuf>=Vec::new();for node in expected.nodes().unwrap(){let path=node.parent().map_or_else(||root.join(node.name()),|p|paths[p].join(node.name()));if let Some(file)=node.file(){fs::write(&path,vec![30+file.index()as u8;if milvago_macos_artifact_identity::APPLICATION_EXECUTABLES.contains(&file.index()){4096}else{64}]).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}else{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}paths.push(path);}
    let path=f.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();let mut request:serde_json::Value=serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(request["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    manifest["schema"]=2.into();manifest["architectures"]=serde_json::json!(["aarch64-apple-darwin"]);manifest["agent_cdhashes"]=serde_json::json!(["07".repeat(20),"0b".repeat(20)]);
    let artifact=|index:usize,pin:u8|{let file=ApplicationFile::from_index(index as u32).unwrap();let data=fs::read(root.join(file.relative_path(if ab_edition()==0{milvago_macos_artifact_identity::Edition::Community}else{milvago_macos_artifact_identity::Edition::Commercial}).unwrap())).unwrap();serde_json::json!({"bytes":data.len(),"sha256":crate::sha256_hex(&data),"cdhashes":[format!("{pin:02x}").repeat(20)]})};
    manifest["application"]=serde_json::json!({"app":artifact(milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[0],12),"safari":artifact(milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[1],13)});manifest["helpers"]["flow"]=artifact(milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[2],10);
    let payload=serde_json::to_vec(&manifest).unwrap();let key=ed25519_dalek::SigningKey::from_bytes(&[42;32]);let mut message=b"milvago.macos-runtime-release.v2\0".to_vec();message.extend_from_slice(&payload);request["release_manifest"]["payload"]=STANDARD.encode(&payload).into();request["release_manifest"]["signature"]=STANDARD.encode(key.sign(&message).to_bytes()).into();intent["release_request"]=serde_json::to_string(&request).unwrap().into();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();f
}
#[derive(Default)]struct AbControl{reads:std::cell::Cell<usize>,revalidations:std::cell::Cell<usize>,closes:std::cell::Cell<usize>,max_read:std::cell::Cell<usize>,eof:std::cell::Cell<bool>,overcount:std::cell::Cell<bool>,mutate:std::cell::Cell<Option<usize>>,mutated:std::cell::Cell<bool>,revalidate_error:std::cell::Cell<bool>,close_error:std::cell::Cell<bool>,stage_error:std::cell::Cell<bool>,stage_close_error:std::cell::Cell<bool>,stage_closes:std::cell::Cell<usize>,stage_revalidations:std::cell::Cell<usize>,installed_open_error:std::cell::Cell<bool>,installed_error:std::cell::Cell<bool>,installed_close_error:std::cell::Cell<bool>,installed_closes:std::cell::Cell<usize>}
type AbCtl=std::rc::Rc<AbControl>;
fn ab_part(file:&File)->Result<application_bundle::Part>{let p=rb_hash(file)?;Ok(application_bundle::Part{bytes:p.bytes,sha256:p.sha256})}
fn ab_layout_paths(expected:&ExpectedInstalledApplication,root:&Path)->Result<Vec<std::path::PathBuf>>{let mut paths:Vec<std::path::PathBuf>=Vec::new();for n in expected.nodes().map_err(|_|refused())?{paths.push(n.parent().map_or_else(||root.join(n.name()),|p|paths[p].join(n.name())));}Ok(paths)}
struct AbInput{root:File,files:Vec<File>,path:std::path::PathBuf,paths:Vec<std::path::PathBuf>,nodes:Vec<RiStamp>,root_node:RiStamp,parts:[application_bundle::Part;milvago_macos_artifact_identity::APPLICATION_FILES],indices:[usize;milvago_macos_artifact_identity::APPLICATION_FILES],control:AbCtl}
impl AbInput{
    fn open(f:&Fixture,expected:&ExpectedInstalledApplication,control:AbCtl)->Result<Self>{
        use std::os::fd::{AsRawFd,FromRawFd};let path=ab_source(f);let root=crate::protected_unix::verify(&path,crate::protected_unix::Leaf::Directory{owner:0,private:true})?;let mut fds=[-1;milvago_macos_artifact_identity::APPLICATION_NODES];
        if unsafe{mlv_application_source_tree_open(root.as_raw_fd(),ab_edition(),fds.as_mut_ptr())}!=1{assert_eq!(unsafe{mlv_application_delivery_tree_close(fds.as_mut_ptr())},1);return Err(refused());}
        let files=fds.into_iter().map(|fd|unsafe{File::from_raw_fd(fd)}).collect::<Vec<_>>();let nodes=files.iter().map(|file|Ok(ri_stamp(&file.metadata()?))).collect::<Result<Vec<_>>>()?;let mut parts=[application_bundle::Part{bytes:0,sha256:[0;32]};milvago_macos_artifact_identity::APPLICATION_FILES];let mut indices=[0;milvago_macos_artifact_identity::APPLICATION_FILES];
        for(i,n)in expected.nodes().map_err(|_|refused())?.iter().enumerate(){if let Some(p)=n.file(){parts[p.index()]=ab_part(&files[i])?;indices[p.index()]=i;}}
        for(i,index)in milvago_macos_artifact_identity::APPLICATION_EXECUTABLES.into_iter().enumerate(){if parts[index]!=(application_bundle::Part{bytes:expected.executable_sizes()[i],sha256:expected.executable_sha256()[i]}){return Err(refused());}}
        let root_node=ri_stamp(&root.metadata()?);let paths=ab_layout_paths(expected,&path)?;let value=Self{root,files,path,paths,nodes,root_node,parts,indices,control};application_bundle::Input::check(&value)?;Ok(value)
    }
}
impl application_bundle::Input for AbInput{
    fn parts(&self)->[application_bundle::Part;milvago_macos_artifact_identity::APPLICATION_FILES]{self.parts}
    fn check(&self)->Result<()>{use std::os::fd::AsRawFd;let fds:[i32;milvago_macos_artifact_identity::APPLICATION_NODES]=std::array::from_fn(|i|self.files[i].as_raw_fd());if unsafe{mlv_application_source_tree_valid(self.root.as_raw_fd(),ab_edition(),fds.as_ptr())}!=1||ri_stamp(&self.root.metadata()?)!=self.root_node||ri_stamp(&fs::symlink_metadata(&self.path)?)!=self.root_node{return Err(refused());}for(i,file)in self.files.iter().enumerate(){if ri_stamp(&file.metadata()?)!=self.nodes[i]{return Err(refused());}}Ok(())}
    fn revalidate(&mut self)->Result<()>{self.control.revalidations.set(self.control.revalidations.get()+1);if self.control.revalidate_error.get(){return Err(refused());}self.check()}
    fn read(&self,part:ApplicationFile,offset:u64,bytes:&mut[u8])->Result<usize>{
        self.check()?;self.control.reads.set(self.control.reads.get()+1);if self.control.mutate.get()==Some(part.index())&&!self.control.mutated.replace(true){fs::write(&self.paths[self.indices[part.index()]],vec![b'X';self.parts[part.index()].bytes as usize])?;}
        if self.control.eof.get(){return Ok(0);}if self.control.overcount.get(){return Ok(bytes.len()+1);}let count=if self.control.max_read.get()==0{bytes.len()}else{bytes.len().min(self.control.max_read.get())};let got=std::os::unix::fs::FileExt::read_at(&self.files[self.indices[part.index()]],&mut bytes[..count],offset)?;self.check()?;Ok(got)
    }
    fn close(self)->Result<()>{self.control.closes.set(self.control.closes.get()+1);let mut result=Ok(());for file in self.files{result=result.and(files::close(file));}result=result.and(files::close(self.root));if self.control.close_error.get(){Err(refused())}else{result}}
}
struct AbNativeStandIn{root:File,files:Vec<File>,path:std::path::PathBuf,nodes:Vec<RiStamp>,root_node:RiStamp,stage:bool,control:AbCtl}
impl AbNativeStandIn{
    fn open(f:&Fixture,expected:&ExpectedInstalledApplication,stage:bool,control:AbCtl)->Result<Self>{
        if !stage&&control.installed_open_error.get(){return Err(refused());}let path=if stage{ab_stage(f)}else{ab_bundle(f)};let root=File::open(&path)?;let paths=ab_layout_paths(expected,&path)?;let files=paths.iter().map(File::open).collect::<std::io::Result<Vec<_>>>()?;let nodes=files.iter().map(|v|Ok(ri_stamp(&v.metadata()?))).collect::<Result<Vec<_>>>()?;
        for(i,node)in [12,30,milvago_macos_artifact_identity::APPLICATION_NODES-9].into_iter().enumerate(){let p=ab_part(&files[node])?;if p.bytes!=expected.executable_sizes()[i]||p.sha256!=expected.executable_sha256()[i]{return Err(refused());}}
        let root_node=ri_stamp(&root.metadata()?);let value=Self{root,files,path,nodes,root_node,stage,control};review_layout::Admission::check(&value)?;Ok(value)
    }
}
impl review_layout::Admission for AbNativeStandIn{
    fn check(&self)->Result<()>{use std::os::fd::AsRawFd;let fds:[i32;milvago_macos_artifact_identity::APPLICATION_NODES]=std::array::from_fn(|i|self.files[i].as_raw_fd());let good=unsafe{if self.stage{mlv_application_staged_tree_valid(self.root.as_raw_fd(),ab_edition(),fds.as_ptr())}else{mlv_application_installed_tree_valid(self.root.as_raw_fd(),ab_edition(),fds.as_ptr())}};if good!=1||ri_stamp(&self.root.metadata()?)!=self.root_node||ri_stamp(&fs::symlink_metadata(&self.path)?)!=self.root_node{return Err(refused());}for(i,f)in self.files.iter().enumerate(){if ri_stamp(&f.metadata()?)!=self.nodes[i]{return Err(refused());}}Ok(())}
    fn revalidate(&mut self)->Result<()>{if self.stage{self.control.stage_revalidations.set(self.control.stage_revalidations.get()+1);}if self.stage&&self.control.stage_error.get()||!self.stage&&self.control.installed_error.get(){return Err(refused());}self.check()}
    fn close(self)->Result<()>{let counter=if self.stage{&self.control.stage_closes}else{&self.control.installed_closes};counter.set(counter.get()+1);let mut result=Ok(());for file in self.files{result=result.and(files::close(file));}result=result.and(files::close(self.root));if self.stage&&self.control.stage_close_error.get()||!self.stage&&self.control.installed_close_error.get(){Err(refused())}else{result}}
}
fn ab_prepare(f:&Fixture,c:AbCtl)->Result<()>{application_bundle::perform(f.source()?,||Ok((ACCOUNT,MACHINE.into())),ab_apps(f),|e|AbInput::open(f,e,c.clone()),|e|AbNativeStandIn::open(f,e,true,c.clone()),|e|AbNativeStandIn::open(f,e,false,c.clone()))}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_publishes_every_file_after_actual_binaries_and_review(){
    let f=ab_fixture();install_binaries(&f).unwrap();rb_prepare(&f,RbCtl::default(),ri_calls()).unwrap();let c=AbCtl::default();ab_prepare(&f,c.clone()).unwrap();
    let expected=ab_seed_expected();for file in ApplicationFile::ALL{let rel=file.relative_path(if ab_edition()==0{milvago_macos_artifact_identity::Edition::Community}else{milvago_macos_artifact_identity::Edition::Commercial}).unwrap();let p=ab_bundle(&f).join(&rel);assert_eq!(fs::read(&p).unwrap(),fs::read(ab_source(&f).join(rel)).unwrap());let m=fs::metadata(p).unwrap();assert_eq!((m.uid(),m.gid(),m.nlink(),m.mode()&0o7777),(0,0,1,file.installed_mode()));}
    assert_eq!(fs::metadata(ab_bundle(&f)).unwrap().mode()&0o7777,0o755);assert_eq!(fs::metadata(ab_parent(&f)).unwrap().gid(),80);assert!(!ab_stage(&f).exists());assert_eq!((c.closes.get(),c.stage_closes.get(),c.installed_closes.get()),(1,1,1));assert!(c.revalidations.get()>=3);
    let receipt:serde_json::Value=serde_json::from_slice(&fs::read(ab_complete(&f)).unwrap()).unwrap();assert_eq!(receipt["nodes"].as_array().unwrap().len(),milvago_macos_artifact_identity::APPLICATION_NODES);assert_eq!(fs::metadata(ab_complete(&f)).unwrap().mode()&0o7777,0o600);assert_eq!(receipt["intent_sha256"],crate::sha256_hex(&fs::read(ab_intent(&f)).unwrap()));assert_eq!(expected.nodes().unwrap().len(),milvago_macos_artifact_identity::APPLICATION_NODES);
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_requires_complete_v2_before_any_intention(){let f=rb_fixture();ab_make_parent(&f);assert!(ab_prepare(&f,AbCtl::default()).is_err());assert!(!ab_intent(&f).exists()&&!ab_stage(&f).exists()&&!ab_bundle(&f).exists());}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_refuses_wrong_source_role_modes_and_external_hardlinks(){
    for index in [0,milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[0],milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[1],milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[2],milvago_macos_artifact_identity::APPLICATION_FILES-2]{for link in [false,true]{let f=ab_fixture();let paths=ab_layout_paths(&ab_seed_expected(),&ab_source(&f)).unwrap();let layout=ab_seed_expected().nodes().unwrap();let n=layout.iter().position(|n|n.file().is_some_and(|p|p.index()==index)).unwrap();let path=&paths[n];if link{let other=f.installation().join("outside-source-hardlink");fs::hard_link(path,&other).unwrap();}else{fs::set_permissions(path,fs::Permissions::from_mode(0o644)).unwrap();}assert!(ab_prepare(&f,AbCtl::default()).is_err());assert!(!ab_intent(&f).exists());}}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_never_adopts_existing_or_partial_names(){
    for which in 0..4{let f=ab_fixture();let path=match which{0=>ab_intent(&f),1=>ab_complete(&f),2=>ab_stage(&f),_=>ab_bundle(&f)};if which>=2{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}else{fs::write(&path,b"preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}let inode=fs::metadata(&path).unwrap().ino();assert!(ab_prepare(&f,AbCtl::default()).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),inode);}
    let f=ab_fixture();ab_prepare(&f,AbCtl::default()).unwrap();let data=fs::read(ab_complete(&f)).unwrap();let inode=fs::metadata(ab_bundle(&f)).unwrap().ino();assert!(ab_prepare(&f,AbCtl::default()).is_err());assert_eq!(fs::read(ab_complete(&f)).unwrap(),data);assert_eq!(fs::metadata(ab_bundle(&f)).unwrap().ino(),inode);
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_interruptions_preserve_private_and_uncertain_public_states(){
    use files::Fault;for fault in [Fault::ApplicationIntent,Fault::ApplicationCopied,Fault::ApplicationStaged,Fault::ApplicationBeforePublish,Fault::ApplicationPrivatePublished,Fault::ApplicationSealed,Fault::ApplicationPublished,Fault::ApplicationComplete,Fault::ApplicationAck]{let f=ab_fixture();files::inject(fault);assert!(ab_prepare(&f,AbCtl::default()).is_err()&&files::fault_consumed());assert!(ab_intent(&f).exists());if ab_stage(&f).exists(){assert_eq!(fs::metadata(ab_stage(&f)).unwrap().mode()&0o7777,0o700);}if fault==Fault::ApplicationPrivatePublished{assert_eq!(fs::metadata(ab_bundle(&f)).unwrap().mode()&0o7777,0o700);}assert!(ab_prepare(&f,AbCtl::default()).is_err());}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_copy_refuses_source_mutations_in_all_three_executables_and_high_resources(){for index in [0,milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[0],milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[1],milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[2],milvago_macos_artifact_identity::APPLICATION_FILES-2]{let f=ab_fixture();let c=AbCtl::default();c.mutate.set(Some(index));assert!(ab_prepare(&f,c.clone()).is_err()&&c.mutated.get());assert!(!ab_bundle(&f).exists()&&!ab_complete(&f).exists());assert_eq!(c.closes.get(),1);}}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_short_reads_succeed_but_eof_or_overcount_refuse(){let f=ab_fixture();let c=AbCtl::default();c.max_read.set(97);ab_prepare(&f,c.clone()).unwrap();assert!(c.reads.get()>150);for over in [false,true]{let f=ab_fixture();let c=AbCtl::default();c.eof.set(!over);c.overcount.set(over);assert!(ab_prepare(&f,c).is_err());assert!(!ab_bundle(&f).exists()&&!ab_complete(&f).exists());}}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_tighter_executable_and_resource_allowances_refuse_before_intent(){
    for resource in [false,true]{let f=ab_fixture();if resource{let paths=ab_layout_paths(&ab_seed_expected(),&ab_source(&f)).unwrap();fs::write(&paths[milvago_macos_artifact_identity::APPLICATION_NODES-2],vec![b'S';8192]).unwrap();}
        let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut old)},0);let tight=libc::rlimit{rlim_cur:if resource{5000}else{4095},rlim_max:old.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&tight)},0);let c=AbCtl::default();let result=ab_prepare(&f,c.clone());assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&old)},0);assert!(result.is_err());assert_eq!(c.closes.get(),usize::from(resource));assert!(!ab_intent(&f).exists()&&!ab_stage(&f).exists());
    }
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_account_guid_or_machine_drift_after_intention_refuses(){
    for which in 0..3{let f=ab_fixture();let c=AbCtl::default();let mut changed=false;let result=application_bundle::perform(f.source().unwrap(),||{if ab_intent(&f).exists(){changed=true;Ok(if which==2{(ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())}else{(changed_record(which==1),MACHINE.into())})}else{Ok((ACCOUNT,MACHINE.into()))}},ab_apps(&f),|e|AbInput::open(&f,e,c.clone()),|e|AbNativeStandIn::open(&f,e,true,c.clone()),|e|AbNativeStandIn::open(&f,e,false,c.clone()));assert!(result.is_err()&&changed);assert!(!ab_bundle(&f).exists()&&!ab_complete(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_rechecks_staged_files_and_extras_after_last_observer(){
    for extra in [false,true]{for index in [0,milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[0],milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[1],milvago_macos_artifact_identity::APPLICATION_EXECUTABLES[2],milvago_macos_artifact_identity::APPLICATION_FILES-2]{let f=ab_fixture();let c=AbCtl::default();let mut changed=false;let paths=ab_layout_paths(&ab_seed_expected(),&ab_stage(&f)).unwrap();let node=ab_seed_expected().nodes().unwrap().iter().position(|n|n.file().is_some_and(|p|p.index()==index)).unwrap();let result=application_bundle::perform(f.source().unwrap(),||{if c.stage_revalidations.get()>0&&c.stage_closes.get()==1&&!changed{changed=true;if extra{fs::write(paths[node].parent().unwrap().join("foreign"),b"preserve").unwrap();}else{fs::write(&paths[node],vec![b'X';fs::metadata(&paths[node]).unwrap().len()as usize]).unwrap();}}Ok((ACCOUNT,MACHINE.into()))},ab_apps(&f),|e|AbInput::open(&f,e,c.clone()),|e|AbNativeStandIn::open(&f,e,true,c.clone()),|e|AbNativeStandIn::open(&f,e,false,c.clone()));assert!(result.is_err()&&changed);assert!(c.stage_revalidations.get()>0&&c.stage_closes.get()==1);assert!(!ab_bundle(&f).exists()&&!ab_complete(&f).exists());}}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_staged_native_revalidation_and_close_errors_prevent_rename(){for close in [false,true]{let f=ab_fixture();let c=AbCtl::default();c.stage_error.set(!close);c.stage_close_error.set(close);assert!(ab_prepare(&f,c.clone()).is_err());assert!(!ab_bundle(&f).exists()&&ab_stage(&f).exists());assert_eq!(c.stage_closes.get(),1);}}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_installed_native_errors_never_acknowledge(){for kind in 0..3{let f=ab_fixture();let c=AbCtl::default();c.installed_open_error.set(kind==0);c.installed_error.set(kind==1);c.installed_close_error.set(kind==2);assert!(ab_prepare(&f,c.clone()).is_err());assert!(ab_bundle(&f).exists());assert_eq!(ab_complete(&f).exists(),kind==2);assert_eq!(c.installed_closes.get(),usize::from(kind!=0));}}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_source_revalidation_and_close_errors_never_acknowledge(){for close in [false,true]{let f=ab_fixture();let c=AbCtl::default();c.revalidate_error.set(!close);c.close_error.set(close);assert!(ab_prepare(&f,c.clone()).is_err());assert_eq!(ab_complete(&f).exists(),close);assert_eq!(c.closes.get(),1);}}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_fresh_release_and_both_publication_leases_are_required(){
    let f=ab_fixture();ab_expiry(&f,-60);let source=f.source().unwrap();assert!(source.runtime_binding.installed_application().is_ok());source.finish().unwrap();assert!(ab_prepare(&f,AbCtl::default()).is_err());assert!(!ab_intent(&f).exists());
    for visibility in [false,true]{let f=ab_fixture();ab_expiry(&f,4);let source=f.source().unwrap();source.check().unwrap();assert!(source.runtime_binding.installed_application().is_ok());let expiry=source.runtime_binding.release_expiry_for_test();source.finish().unwrap();files::inject(if visibility{files::Fault::ApplicationBeforeVisibilityExpiryDelay}else{files::Fault::ApplicationBeforePublishExpiryDelay});assert!(ab_prepare(&f,AbCtl::default()).is_err()&&files::fault_consumed());assert!(milvago_browser_agent::Timestamp::now()>=expiry);assert!(!ab_complete(&f).exists());if visibility{assert_eq!(fs::metadata(ab_bundle(&f)).unwrap().mode()&0o7777,0o700);}else{assert!(!ab_bundle(&f).exists());}}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_original_operation_deadline_survives_observation(){let f=ab_fixture();let mut source=f.source().unwrap();assert!(Phase::ApplicationBundle.restore_started(&mut source,Instant::now()-std::time::Duration::from_secs(30)).is_err());let c=AbCtl::default();assert!(application_bundle::perform(source,||Ok((ACCOUNT,MACHINE.into())),ab_apps(&f),|e|AbInput::open(&f,e,c.clone()),|e|AbNativeStandIn::open(&f,e,true,c.clone()),|e|AbNativeStandIn::open(&f,e,false,c.clone())).is_err());assert!(!ab_intent(&f).exists());}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_symlinks_and_fifo_are_refused_without_blocking(){
    for fifo in [false,true]{let f=ab_fixture();let paths=ab_layout_paths(&ab_seed_expected(),&ab_source(&f)).unwrap();let path=&paths[milvago_macos_artifact_identity::APPLICATION_NODES-2];fs::remove_file(path).unwrap();if fifo{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);}else{std::os::unix::fs::symlink("/dev/null",path).unwrap();}assert!(ab_prepare(&f,AbCtl::default()).is_err());assert!(!ab_intent(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_parent_rename_of_private_stage_refuses_without_cleanup(){
    let f=ab_fixture();let c=AbCtl::default();let mut changed=false;let moved=ab_parent(&f).join("preserved-moved-stage");let result=application_bundle::perform(f.source().unwrap(),||{if c.stage_revalidations.get()>0&&c.stage_closes.get()==1&&!changed{fs::rename(ab_stage(&f),&moved).unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))},ab_apps(&f),|e|AbInput::open(&f,e,c.clone()),|e|AbNativeStandIn::open(&f,e,true,c.clone()),|e|AbNativeStandIn::open(&f,e,false,c.clone()));assert!(result.is_err()&&changed);assert!(moved.exists()&&ab_intent(&f).exists());assert_eq!(fs::metadata(moved).unwrap().mode()&0o7777,0o700);assert!(!ab_bundle(&f).exists()&&!ab_complete(&f).exists());
}

fn ab_expected(f:&Fixture)->std::path::PathBuf{f.path().join("application-runtime.expected")}
fn ab_expected_pending(f:&Fixture)->std::path::PathBuf{f.path().join(".application-runtime.pending")}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_expected_input_binds_full_release_runtime_account_and_all_roles(){
    let f=ab_fixture();let source=f.source().unwrap();let commitment=source.runtime_binding.release_commitment();let expected=source.runtime_binding.installed_application().unwrap();source.finish().unwrap();
    let runtime=fs::read(f.path().join("runtime.json")).unwrap();ab_prepare(&f,AbCtl::default()).unwrap();let raw=fs::read(ab_expected(&f)).unwrap();
    assert_eq!(raw.len(),438);let input=milvago_macos_artifact_identity::ApplicationOperationalInput::from_bytes(&raw).unwrap();
    assert_eq!(input.expected(),expected);assert_eq!((input.service_uid(),input.service_gid()),(ACCOUNT.uid,ACCOUNT.gid));
    assert_eq!(*input.runtime_sha256(),<[u8;32]>::from(sha2::Sha256::digest(&runtime)));assert_eq!(*input.release_commitment(),commitment);
    let intent:serde_json::Value=serde_json::from_slice(&fs::read(ab_intent(&f)).unwrap()).unwrap();let source:Vec<u8>=serde_json::from_value(intent["source"].clone()).unwrap();assert_eq!(input.installation_source().as_slice(),source.as_slice());
    let m=fs::metadata(ab_expected(&f)).unwrap();assert_eq!((m.uid(),m.gid(),m.nlink(),m.mode()&0o7777),(0,0,1,0o644));assert!(!ab_expected_pending(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_expected_existing_final_or_pending_refuses_before_effects(){
    for pending in [false,true]{let f=ab_fixture();let path=if pending{ab_expected_pending(&f)}else{ab_expected(&f)};fs::write(&path,b"preserve").unwrap();let inode=fs::metadata(&path).unwrap().ino();let c=AbCtl::default();assert!(ab_prepare(&f,c.clone()).is_err());assert_eq!(c.reads.get(),0);assert!(!ab_intent(&f).exists()&&!ab_stage(&f).exists()&&!ab_bundle(&f).exists());assert_eq!(fs::read(&path).unwrap(),b"preserve");assert_eq!(fs::metadata(&path).unwrap().ino(),inode);}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_expected_interruptions_keep_partial_or_complete_without_ack(){
    use files::Fault;
    for fault in [Fault::ApplicationExpectedPrepared,Fault::ApplicationExpectedBeforePublish,Fault::ApplicationExpectedPublished,Fault::ApplicationExpectedClose]{
        let f=ab_fixture();files::inject(fault);assert!(ab_prepare(&f,AbCtl::default()).is_err()&&files::fault_consumed());assert!(ab_bundle(&f).exists()&&ab_complete(&f).exists());
        let final_exists=matches!(fault,Fault::ApplicationExpectedPublished|Fault::ApplicationExpectedClose);assert_eq!(ab_expected(&f).exists(),final_exists);assert_eq!(ab_expected_pending(&f).exists(),!final_exists);
        let path=if final_exists{ab_expected(&f)}else{ab_expected_pending(&f)};let before=fs::read(&path).unwrap();let inode=fs::metadata(&path).unwrap().ino();assert_eq!(before.len(),438);
        assert_eq!(fs::metadata(&path).unwrap().mode()&0o7777,if fault==Fault::ApplicationExpectedPrepared{0o600}else{0o644});assert!(ab_prepare(&f,AbCtl::default()).is_err());assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
    }
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_runtime_must_be_readable_by_the_actual_activation_contract(){
    for kind in 0..4{let f=ab_fixture();let path=f.path().join("runtime.json");match kind{0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap(),1=>{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(name.as_ptr(),0,80)},0);},2=>fs::set_permissions(f.path(),fs::Permissions::from_mode(0o700)).unwrap(),_=>fs::hard_link(&path,f.path().join("runtime.alias")).unwrap()};
        if kind<2{let source=f.source().unwrap_or_else(|e|panic!("generic runtime control kind={kind}: {e}"));source.check().unwrap();source.finish().unwrap();}else{assert!(f.source().is_err());}
        let c=AbCtl::default();assert!(ab_prepare(&f,c.clone()).is_err());assert_eq!(c.reads.get(),0);assert!(!ab_intent(&f).exists()&&!ab_expected(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_expected_late_byte_mutation_never_acknowledges(){
    let f=ab_fixture();let c=AbCtl::default();let mut changed=false;let result=application_bundle::perform(f.source().unwrap(),||{if ab_expected(&f).exists()&&!changed{changed=true;let mut data=fs::read(ab_expected(&f)).unwrap();data[134]^=1;fs::write(ab_expected(&f),data).unwrap();}Ok((ACCOUNT,MACHINE.into()))},ab_apps(&f),|e|AbInput::open(&f,e,c.clone()),|e|AbNativeStandIn::open(&f,e,true,c.clone()),|e|AbNativeStandIn::open(&f,e,false,c.clone()));assert!(result.is_err()&&changed);assert!(ab_expected(&f).exists()&&ab_complete(&f).exists());assert_eq!((c.closes.get(),c.installed_closes.get()),(1,1));
}
#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_expected_bound_to_app_even_when_public_runtime_is_identical(){
    let a=ab_fixture();let b=ab_fixture();let runtime=fs::read(a.path().join("runtime.json")).unwrap();assert_eq!(runtime,fs::read(b.path().join("runtime.json")).unwrap());
    // Only the signed complete application role changes; the public runtime
    // deliberately retains its historical four-role projection.
    use ed25519_dalek::Signer;let path=b.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();let mut request:serde_json::Value=serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(request["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();manifest["application"]["app"]["cdhashes"]=serde_json::json!(["0e".repeat(20)]);let payload=serde_json::to_vec(&manifest).unwrap();let mut msg=b"milvago.macos-runtime-release.v2\0".to_vec();msg.extend_from_slice(&payload);let key=ed25519_dalek::SigningKey::from_bytes(&[42;32]);request["release_manifest"]["payload"]=STANDARD.encode(payload).into();request["release_manifest"]["signature"]=STANDARD.encode(key.sign(&msg).to_bytes()).into();intent["release_request"]=serde_json::to_string(&request).unwrap().into();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();
    ab_prepare(&a,AbCtl::default()).unwrap();ab_prepare(&b,AbCtl::default()).unwrap();let fa=milvago_macos_artifact_identity::ApplicationOperationalInput::from_bytes(&fs::read(ab_expected(&a)).unwrap()).unwrap();let fb=milvago_macos_artifact_identity::ApplicationOperationalInput::from_bytes(&fs::read(ab_expected(&b)).unwrap()).unwrap();assert_eq!(fa.runtime_sha256(),fb.runtime_sha256());assert_ne!(fa.expected(),fb.expected());assert_ne!(fa.release_commitment(),fb.release_commitment());assert_ne!(fa.bytes(),fb.bytes());
}

#[test]#[ignore="isolated CHOWN-only complete application placement"]
fn macos_application_bundle_root_expected_rename_checks_a_fresh_lease_after_all_admissions(){
    let f=ab_fixture();ab_expiry(&f,4);let source=f.source().unwrap();source.check().unwrap();let expiry=source.runtime_binding.release_expiry_for_test();assert!(source.runtime_binding.installed_application().is_ok());source.finish().unwrap();
    files::inject(files::Fault::ApplicationExpectedBeforePublishExpiryDelay);assert!(ab_prepare(&f,AbCtl::default()).is_err()&&files::fault_consumed());assert!(milvago_browser_agent::Timestamp::now()>=expiry);assert!(ab_bundle(&f).exists()&&ab_complete(&f).exists());assert!(!ab_expected(&f).exists()&&ab_expected_pending(&f).exists());assert_eq!(fs::metadata(ab_expected_pending(&f)).unwrap().mode()&0o7777,0o644);
}
