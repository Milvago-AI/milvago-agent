// Dummy bytes never run. The fixture retains the real C private topology and
// actual readonly FDs; only unavailable Apple signature inspection is replaced.
unsafe extern "C"{fn mlv_review_source_tree_open(root:i32,fds:*mut i32)->i32;fn mlv_review_source_tree_valid(root:i32,fds:*const i32)->i32;}
fn rb_source(f:&Fixture)->std::path::PathBuf{f.installation().join("review-source/Milvago Review.app")}
fn rb_intent(f:&Fixture)->std::path::PathBuf{f.installation().join("review-bundle.intent.json")}
fn rb_complete(f:&Fixture)->std::path::PathBuf{f.installation().join("review-bundle.complete.json")}
fn rb_stage(f:&Fixture)->std::path::PathBuf{f.path().join(".review-app.pending")}
fn rb_fixture()->Fixture{
    let f=binaries_fixture();let root=rb_source(&f);fs::create_dir(root.parent().unwrap()).unwrap();fs::set_permissions(root.parent().unwrap(),fs::Permissions::from_mode(0o700)).unwrap();fs::create_dir(&root).unwrap();fs::set_permissions(&root,fs::Permissions::from_mode(0o700)).unwrap();
    for name in RI_DIRS{fs::create_dir(root.join(name)).unwrap();fs::set_permissions(root.join(name),fs::Permissions::from_mode(0o700)).unwrap();}
    for (index,name)in RI_FILES.iter().enumerate(){fs::write(root.join(name),vec![if index==2{b'V'}else{b'R'+index as u8};if index==1||index==2{4096}else{64}]).unwrap();fs::set_permissions(root.join(name),fs::Permissions::from_mode(0o600)).unwrap();}
    use ed25519_dalek::Signer;
    let path=f.installation().join("runtime-bootstrap.json");let mut intent:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();let mut request:serde_json::Value=serde_json::from_str(intent["release_request"].as_str().unwrap()).unwrap();let mut manifest:serde_json::Value=serde_json::from_slice(&STANDARD.decode(request["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();
    for (role,index)in [("review",1),("verifier",2)]{let bytes=fs::read(root.join(RI_FILES[index])).unwrap();manifest["helpers"][role]["bytes"]=(bytes.len()as u64).into();manifest["helpers"][role]["sha256"]=crate::sha256_hex(&bytes).into();}
    let payload=serde_json::to_vec(&manifest).unwrap();let mut message=b"milvago.macos-runtime-release.v1\0".to_vec();message.extend_from_slice(&payload);let key=ed25519_dalek::SigningKey::from_bytes(&[42;32]);request["release_manifest"]["payload"]=STANDARD.encode(&payload).into();request["release_manifest"]["signature"]=STANDARD.encode(key.sign(&message).to_bytes()).into();intent["release_request"]=String::from_utf8(serde_json::to_vec(&request).unwrap()).unwrap().into();fs::write(path,serde_json::to_vec(&intent).unwrap()).unwrap();f
}
fn rb_hash(file:&File)->Result<review_bundle::Part>{
    use sha2::{Digest,Sha256};use std::os::unix::fs::FileExt;
    let bytes=file.metadata()?.len();let mut hash=Sha256::new();let mut buffer=[0;65536];let mut offset=0;
    while offset<bytes{let n=file.read_at(&mut buffer[..(bytes-offset).min(65536)as usize],offset)?;if n==0{return Err(refused());}hash.update(&buffer[..n]);offset+=n as u64;}Ok(review_bundle::Part{bytes,sha256:hash.finalize().into()})
}
#[derive(Default)]struct RbControl{reads:std::cell::Cell<usize>,revalidations:std::cell::Cell<usize>,closes:std::cell::Cell<usize>,max_read:std::cell::Cell<usize>,eof:std::cell::Cell<bool>,overcount:std::cell::Cell<bool>,mutate:std::cell::Cell<Option<usize>>,mutated:std::cell::Cell<bool>,revalidate_error:std::cell::Cell<bool>,close_error:std::cell::Cell<bool>}
type RbCtl=std::rc::Rc<RbControl>;
struct RbInput{root:File,files:Vec<File>,path:std::path::PathBuf,nodes:Vec<RiStamp>,root_node:RiStamp,parts:[review_bundle::Part;5],control:RbCtl}
impl RbInput{
    fn open(f:&Fixture,expected:&milvago_macos_artifact_identity::ExpectedInstalledReview,control:RbCtl)->Result<Self>{
        use std::os::fd::{AsRawFd,FromRawFd};
        assert_eq!(expected.source_path(),Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("installation/review-source/Milvago Review.app"));
        let path=rb_source(f);let root=crate::protected_unix::verify(&path,crate::protected_unix::Leaf::Directory{owner:0,private:true})?;let mut fds=[-1;8];
        if unsafe{mlv_review_source_tree_open(root.as_raw_fd(),fds.as_mut_ptr())}!=1{assert_eq!(unsafe{mlv_review_delivery_tree_close(fds.as_mut_ptr())},1);return Err(refused());}
        let files=fds.into_iter().map(|fd|unsafe{File::from_raw_fd(fd)}).collect::<Vec<_>>();let nodes=files.iter().map(|file|Ok(ri_stamp(&file.metadata()?))).collect::<Result<Vec<_>>>()?;
        let parts=[rb_hash(&files[3])?,rb_hash(&files[4])?,rb_hash(&files[5])?,rb_hash(&files[6])?,rb_hash(&files[7])?];
        for(i,(bytes,sha256))in expected.executable_sizes().into_iter().zip(expected.executable_sha256()).enumerate(){if parts[i+1]!=(review_bundle::Part{bytes,sha256}){return Err(refused());}}
        let root_node=ri_stamp(&root.metadata()?);let held=Self{root,files,path,nodes,root_node,parts,control};review_bundle::Input::check(&held)?;Ok(held)
    }
}
impl review_bundle::Input for RbInput{
    fn parts(&self)->[review_bundle::Part;5]{self.parts}
    fn check(&self)->Result<()>{
        use std::os::fd::AsRawFd;let fds:[i32;8]=std::array::from_fn(|i|self.files[i].as_raw_fd());
        if unsafe{mlv_review_source_tree_valid(self.root.as_raw_fd(),fds.as_ptr())}!=1||ri_stamp(&self.root.metadata()?)!=self.root_node||ri_stamp(&fs::symlink_metadata(&self.path)?)!=self.root_node{return Err(refused());}
        for(i,file)in self.files.iter().enumerate(){if ri_stamp(&file.metadata()?)!=self.nodes[i]{return Err(refused());}}Ok(())
    }
    fn revalidate(&mut self)->Result<()>{self.control.revalidations.set(self.control.revalidations.get()+1);self.check()?;for(i,part)in self.parts.iter().enumerate(){if rb_hash(&self.files[i+3])?!=*part{return Err(refused());}}if self.control.revalidate_error.get(){return Err(refused());}Ok(())}
    fn read(&self,part:milvago_macos_artifact_identity::ReviewFile,offset:u64,bytes:&mut[u8])->Result<usize>{
        use std::os::unix::fs::FileExt;self.check()?;self.control.reads.set(self.control.reads.get()+1);
        if let Some(index)=self.control.mutate.get(){if !self.control.mutated.replace(true){fs::write(self.path.join(RI_FILES[index]),vec![b'X';self.parts[index].bytes as usize])?;}}
        if self.control.eof.get(){return Ok(0);}if self.control.overcount.get(){return Ok(bytes.len()+1);}
        let count=if self.control.max_read.get()==0{bytes.len()}else{bytes.len().min(self.control.max_read.get())};let got=self.files[part as usize+3].read_at(&mut bytes[..count],offset)?;self.check()?;Ok(got)
    }
    fn close(self)->Result<()>{self.control.closes.set(self.control.closes.get()+1);let mut result=Ok(());for file in self.files{result=result.and(files::close(file));}result=result.and(files::close(self.root));if self.control.close_error.get(){return Err(refused());}result}
}
fn rb_prepare(f:&Fixture,control:RbCtl,calls:RiCalls)->Result<()>{review_bundle::perform(f.source()?,||Ok((ACCOUNT,MACHINE.into())),|expected|RbInput::open(f,expected,control),|_|ri_open(f,calls,false,false))}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_publishes_exact_five_files_and_private_completion(){
    let f=rb_fixture();let control=RbCtl::default();let calls=ri_calls();let original=RI_FILES.map(|n|fs::read(rb_source(&f).join(n)).unwrap());rb_prepare(&f,control.clone(),calls.clone()).unwrap();
    for(i,name)in RI_FILES.iter().enumerate(){let path=ri_bundle(&f).join(name);assert_eq!(fs::read(&path).unwrap(),original[i]);let m=fs::metadata(&path).unwrap();assert_eq!((m.uid(),m.gid(),m.nlink(),m.mode()&0o7777),(0,0,1,if i==1||i==2{0o755}else{0o644}));assert_eq!(fs::metadata(rb_source(&f).join(name)).unwrap().mode()&0o7777,0o600);}
    assert_eq!(fs::metadata(ri_bundle(&f)).unwrap().mode()&0o7777,0o755);assert_eq!(fs::metadata(rb_complete(&f)).unwrap().mode()&0o7777,0o600);assert!(!rb_stage(&f).exists());assert_eq!(control.closes.get(),1);assert_eq!(calls.borrow().iter().filter(|v|**v=="close").count(),1);assert!(control.revalidations.get()>=3);
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_actual_placement_feeds_real_per_user_preparation(){
    let f=rb_fixture();install_binaries(&f).unwrap();rb_prepare(&f,RbCtl::default(),ri_calls()).unwrap();let calls=ri_calls();review_layout::perform(f.source().unwrap(),&review_request(REVIEW_UID),||Ok((ACCOUNT,MACHINE.into())),|uid|Ok(review_identity(uid)),|_|ri_open(&f,calls,false,false)).unwrap();assert!(rb_complete(&f).exists()&&review_journal(&f,REVIEW_UID).join("review-layout.complete.json").exists());assert_eq!(review_nodes(&f,REVIEW_UID).len(),51);
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_production_refuses_unavailable_native_before_intent(){let f=rb_fixture();assert!(review_bundle::install(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!rb_intent(&f).exists()&&!ri_bundle(&f).exists());}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_each_missing_or_changed_signed_executable_is_refused(){
    for i in 0..5{let f=rb_fixture();fs::remove_file(rb_source(&f).join(RI_FILES[i])).unwrap();assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());assert!(!rb_intent(&f).exists());}
    for i in [1,2]{let f=rb_fixture();fs::write(rb_source(&f).join(RI_FILES[i]),vec![b'X';4096]).unwrap();assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());assert!(!rb_intent(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_private_source_modes_links_fifo_and_groups_are_closed(){
    for which in 0..6{let f=rb_fixture();let path=rb_source(&f).join(RI_FILES[0]);let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();match which{
        0=>fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap(),1=>fs::hard_link(&path,f.path().join("held-source-link")).unwrap(),2=>{fs::remove_file(&path).unwrap();symlink("MacOS/milvago-macos-review",&path).unwrap();},3=>{fs::remove_file(&path).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);},4=>{assert_eq!(unsafe{libc::chown(name.as_ptr(),0,1001)},0);},_=>fs::set_permissions(rb_source(&f),fs::Permissions::from_mode(0o755)).unwrap(),};assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());assert!(!rb_intent(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_unknown_source_entries_are_preserved_and_refused(){for dir in ["","Contents","Contents/MacOS","Contents/_CodeSignature"]{let f=rb_fixture();let path=rb_source(&f).join(dir).join("foreign");fs::write(&path,b"preserve").unwrap();assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());assert_eq!(fs::read(path).unwrap(),b"preserve");assert!(!rb_intent(&f).exists());}}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_existing_destinations_records_and_stages_are_never_adopted(){
    for kind in 0..5{let f=rb_fixture();let path=match kind{0=>rb_stage(&f),1=>ri_bundle(&f),2=>rb_intent(&f),_=>rb_complete(&f)};if kind<2{fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();}else{fs::write(&path,b"preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();}let inode=fs::metadata(&path).unwrap().ino();assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());assert_eq!(fs::metadata(&path).unwrap().ino(),inode);}
    let f=rb_fixture();rb_prepare(&f,RbCtl::default(),ri_calls()).unwrap();let inode=fs::metadata(ri_bundle(&f)).unwrap().ino();let record=fs::read(rb_complete(&f)).unwrap();assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());assert_eq!(fs::metadata(ri_bundle(&f)).unwrap().ino(),inode);assert_eq!(fs::read(rb_complete(&f)).unwrap(),record);
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_interruptions_keep_private_namespace_and_uncertain_states(){
    use files::Fault;for point in [Fault::ReviewBundleIntent,Fault::ReviewBundleCopied,Fault::ReviewBundleStaged,Fault::ReviewBundleBeforePublish,Fault::ReviewBundlePrivatePublished,Fault::ReviewBundlePublished,Fault::ReviewBundleComplete,Fault::ReviewBundleAck]{let f=rb_fixture();files::inject(point);assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err()&&files::fault_consumed());if rb_stage(&f).exists(){assert_eq!(fs::metadata(rb_stage(&f)).unwrap().mode()&0o7777,0o700);}if point==Fault::ReviewBundlePrivatePublished{assert_eq!(fs::metadata(ri_bundle(&f)).unwrap().mode()&0o7777,0o700);}assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_fresh_release_and_both_visibility_leases_are_required(){
    let f=rb_fixture();binary_expiry(&f,-60);assert!(rb_prepare(&f,RbCtl::default(),ri_calls()).is_err());assert!(!rb_intent(&f).exists());
    for visibility in [false,true]{let f=rb_fixture();binary_expiry(&f,4);let source=f.source().unwrap();let expiry=source.runtime_binding.release_expiry_for_test();files::inject(if visibility{files::Fault::ReviewBundleBeforeVisibilityExpiryDelay}else{files::Fault::ReviewBundleBeforePublishExpiryDelay});assert!(review_bundle::perform(source,||Ok((ACCOUNT,MACHINE.into())),|e|RbInput::open(&f,e,RbCtl::default()),|_|ri_open(&f,ri_calls(),false,false)).is_err());assert!(files::fault_consumed()&&milvago_browser_agent::Timestamp::now()>=expiry);assert!(!rb_complete(&f).exists());if visibility{assert_eq!(fs::metadata(ri_bundle(&f)).unwrap().mode()&0o7777,0o700);}else{assert!(!ri_bundle(&f).exists());assert_eq!(fs::metadata(rb_stage(&f)).unwrap().mode()&0o7777,0o700);}}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_each_staged_file_is_rechecked_after_last_observer(){
    for i in 0..5{let f=rb_fixture();let control=RbCtl::default();let mut changed=false;let result=review_bundle::perform(f.source().unwrap(),||{if control.revalidations.get()>0&&!changed{let path=rb_stage(&f).join(RI_FILES[i]);let size=fs::metadata(&path).unwrap().len();fs::write(path,vec![b'X';size as usize]).unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))},|e|RbInput::open(&f,e,control.clone()),|_|ri_open(&f,ri_calls(),false,false));assert!(result.is_err()&&changed);assert!(!ri_bundle(&f).exists()&&!rb_complete(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_extra_staged_entries_at_every_level_prevent_publication(){
    for dir in ["","Contents","Contents/MacOS","Contents/_CodeSignature"]{let f=rb_fixture();let control=RbCtl::default();let mut changed=false;let path=rb_stage(&f).join(dir).join("foreign");let result=review_bundle::perform(f.source().unwrap(),||{if control.revalidations.get()>0&&!changed{fs::write(&path,b"preserve").unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))},|e|RbInput::open(&f,e,control.clone()),|_|ri_open(&f,ri_calls(),false,false));assert!(result.is_err()&&changed);assert_eq!(fs::read(&path).unwrap(),b"preserve");assert!(!ri_bundle(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_mutation_of_each_source_file_during_copy_refuses_publication(){for i in 0..5{let f=rb_fixture();let control=RbCtl::default();control.mutate.set(Some(i));assert!(rb_prepare(&f,control.clone(),ri_calls()).is_err());assert!(control.mutated.get());assert!(!ri_bundle(&f).exists()&&!rb_complete(&f).exists());assert_eq!(control.closes.get(),1);}}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_short_reads_work_but_early_eof_or_overcount_is_refused(){
    let f=rb_fixture();let control=RbCtl::default();control.max_read.set(7);rb_prepare(&f,control.clone(),ri_calls()).unwrap();assert!(control.reads.get()>1000);
    for over in [false,true]{let f=rb_fixture();let control=RbCtl::default();control.eof.set(!over);control.overcount.set(over);assert!(rb_prepare(&f,control,ri_calls()).is_err());assert!(!ri_bundle(&f).exists()&&!rb_complete(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_tighter_inherited_file_limit_refuses_before_intention(){
    let f=rb_fixture();let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut old)},0);let tight=libc::rlimit{rlim_cur:4095,rlim_max:old.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&tight)},0);let result=rb_prepare(&f,RbCtl::default(),ri_calls());assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&old)},0);assert!(result.is_err());assert!(!rb_intent(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_resource_size_also_obeys_tighter_inherited_file_limit(){
    let f=rb_fixture();fs::write(rb_source(&f).join(RI_FILES[3]),vec![b'S';8192]).unwrap();let control=RbCtl::default();
    let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut old)},0);let tight=libc::rlimit{rlim_cur:5000,rlim_max:old.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&tight)},0);
    let opened=std::cell::Cell::new(false);let result=review_bundle::perform(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|e|{let input=RbInput::open(&f,e,control.clone())?;opened.set(true);Ok(input)},|_|ri_open(&f,ri_calls(),false,false));assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&old)},0);
    assert!(result.is_err()&&opened.get());assert_eq!(control.closes.get(),1);assert!(!rb_intent(&f).exists()&&!rb_stage(&f).exists()&&!ri_bundle(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_original_started_and_account_guid_or_machine_drift_are_kept(){
    let f=rb_fixture();let mut source=f.source().unwrap();let started=Instant::now()-std::time::Duration::from_secs(30);assert!(Phase::ReviewBundle.restore_started(&mut source,started).is_err());assert!(review_bundle::perform(source,||Ok((ACCOUNT,MACHINE.into())),|e|RbInput::open(&f,e,RbCtl::default()),|_|ri_open(&f,ri_calls(),false,false)).is_err());assert!(!rb_intent(&f).exists());
    for which in 0..3{let f=rb_fixture();let mut changed=false;let result=review_bundle::perform(f.source().unwrap(),||{if rb_intent(&f).exists(){changed=true;Ok(if which==2{(ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())}else{(changed_record(which==1),MACHINE.into())})}else{Ok((ACCOUNT,MACHINE.into()))}},|e|RbInput::open(&f,e,RbCtl::default()),|_|ri_open(&f,ri_calls(),false,false));assert!(result.is_err()&&changed);assert!(!ri_bundle(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_native_installed_failure_keeps_code_without_completion(){let f=rb_fixture();let control=RbCtl::default();let result=review_bundle::perform::<RbInput,RiNativeStandIn>(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|e|RbInput::open(&f,e,control.clone()),|_|{assert!(ri_bundle(&f).exists());Err(refused())});assert!(result.is_err());assert!(ri_bundle(&f).exists()&&!rb_complete(&f).exists());assert_eq!(control.closes.get(),1);}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_late_native_revalidation_or_close_failure_refuses_ack(){
    for close in [false,true]{let f=rb_fixture();let calls=ri_calls();let result=review_bundle::perform(f.source().unwrap(),||Ok((ACCOUNT,MACHINE.into())),|e|RbInput::open(&f,e,RbCtl::default()),|_|ri_open(&f,calls.clone(),!close,close));assert!(result.is_err());assert!(ri_bundle(&f).exists());assert_eq!(calls.borrow().iter().filter(|v|**v=="close").count(),1);assert_eq!(rb_complete(&f).exists(),close);}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_source_revalidation_and_close_errors_never_acknowledge(){
    for close in [false,true]{let f=rb_fixture();let control=RbCtl::default();control.revalidate_error.set(!close);control.close_error.set(close);assert!(rb_prepare(&f,control.clone(),ri_calls()).is_err());assert_eq!(control.closes.get(),1);assert_eq!(ri_bundle(&f).exists(),close);assert_eq!(rb_complete(&f).exists(),close);}
}
#[test]#[ignore="isolated CHOWN-only Review bundle placement"]
fn macos_review_bundle_root_last_observer_cannot_mutate_any_completed_public_file(){
    for i in 0..5{let f=rb_fixture();let mut changed=false;let result=review_bundle::perform(f.source().unwrap(),||{if rb_complete(&f).exists()&&!changed{let path=ri_bundle(&f).join(RI_FILES[i]);let size=fs::metadata(&path).unwrap().len();fs::write(path,vec![b'X';size as usize]).unwrap();changed=true;}Ok((ACCOUNT,MACHINE.into()))},|e|RbInput::open(&f,e,RbCtl::default()),|_|ri_open(&f,ri_calls(),false,false));assert!(result.is_err()&&changed);assert!(rb_complete(&f).exists());}
}
