// Actual old/new publication files and startup prefixes under both service
// readers. Native Apple observations remain fixtures, never a bootstrap permit.
fn parent_launchd_fixture(tls:bool,old:bool,start:usize,short:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,release_parent::metadata::Layouts,release_parent::metadata::Components,release_parent::metadata::ReadContext,release_parent::metadata::Preparation,release_parent::metadata::Launchd,crate::proxy::clock::Cap){
    let held=std::cell::RefCell::new(None);
    let(f,locks,parent,view,swap)=parent_context_fixture_discovery(tls,short,true,old,true,if old{Some((start,true))}else{None},|f,source,op,observation,publication|{
        let(capture,_)=crate::proxy::clock::Capture::fixture(1).unwrap();let original=capture.cap(std::time::Duration::from_secs(180)).unwrap();
        let next=source.runtime_binding.replacement().unwrap().requests().unwrap().1;let expected=source.runtime_binding.successor_requirements(&next).unwrap();
        let layouts=release_parent::metadata::capture_layouts(source,op,&expected,observation,publication,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let global=release_parent::metadata::capture_components(source,op,&expected,observation,publication,&||Ok(())).unwrap();
        let context=release_parent::metadata::capture_read_context(source,op,&expected,observation,publication,|_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),&||Ok(())).unwrap();
        let prepared=release_parent::metadata::capture_preparation(source,op,&expected,observation,publication,&||Ok(())).unwrap();let before=parent_jobs_fds(f);
        let launchd=release_parent::metadata::capture_launchd(source,launchd_directory(f),op,&expected,observation,publication,&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(f).len(),before.len()+2);
        *held.borrow_mut()=Some((layouts,global,context,prepared,launchd,original));
    });let(layouts,global,context,prepared,launchd,original)=held.into_inner().unwrap();(f,locks,parent,view,swap,layouts,global,context,prepared,launchd,original)
}
impl ParentPreparationProofs<'_,'_>{
    fn observe_launchd(&mut self,p:&mut release_parent::metadata::Launchd,i:&Identity,v:&release_parent::View,prepared:&release_parent::metadata::Preparation)->Result<()>{p.observe(i,v,&mut self.code,&self.jobs,&self.layouts,&self.global,&self.service,prepared,&|uid|Ok(review_identity(uid)),&||Ok(()))}
    fn check_launchd(&self,p:&release_parent::metadata::Launchd,i:&Identity,v:&release_parent::View,prepared:&release_parent::metadata::Preparation,guard:&impl Fn()->Result<()>)->Result<()>{p.check(i,v,&self.code,&self.jobs,&self.layouts,&self.global,&self.service,prepared,&|uid|Ok(review_identity(uid)),guard)}
    fn launchd_witnesses(&self,p:&release_parent::metadata::Launchd,i:&Identity,v:&release_parent::View,prepared:&release_parent::metadata::Preparation)->Result<([[u8;32];2],[u8;32])>{p.witnesses(i,v,&self.code,&self.jobs,&self.layouts,&self.global,&self.service,prepared,&|uid|Ok(review_identity(uid)),&||Ok(()))}
    fn close_launchd(&self,p:release_parent::metadata::Launchd,i:&Identity,v:&release_parent::View,prepared:&release_parent::metadata::Preparation)->Result<()>{p.close(i,v,&self.code,&self.jobs,&self.layouts,&self.global,&self.service,prepared,&|uid|Ok(review_identity(uid)),&||Ok(()))}
}
fn parent_launchd_apply(swap:&mut release_runtime::RuntimeSwap,archive:bool){swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();if archive{swap.archive_start_records(&||Ok(()),&||Ok(())).unwrap();}}
#[test]#[ignore="isolated exact future discovery publication and every old startup prefix match actual producer witnesses"]
fn macos_parent_launchd_root_real_publication_and_archive_witnesses(){
    for(tls,old,count)in [(false,false,0),(false,true,0),(false,true,1),(false,true,2),(false,true,3),(true,true,4)]{
        let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,mut discovery,original)=parent_launchd_fixture(tls,old,count,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,tls);parent_preparation_apply(&mut swap);proofs.observe(&mut prepared,&parent,&view).unwrap();parent_launchd_apply(&mut swap,true);let before=parent_jobs_fds(&f);
        proofs.observe_launchd(&mut discovery,&parent,&view,&prepared).unwrap();assert_eq!(parent_jobs_fds(&f).len(),before.len()+6);let(publication,archive)=proofs.launchd_witnesses(&discovery,&parent,&view,&prepared).unwrap();assert_eq!(publication,swap.launchd_witnesses(&||Ok(()),&||Ok(())).unwrap());assert_eq!(archive,swap.start_archive_witness(&||Ok(()),&||Ok(())).unwrap());assert!(!application_activation_clear(f.path()));assert!(f.source().is_err());
        proofs.close_launchd(discovery,&parent,&view,&prepared).unwrap();assert_eq!(parent_jobs_fds(&f).len()+2,before.len());proofs.close_prepared(prepared,&parent,&view).unwrap();proofs.close(&parent,&view).unwrap();parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated publication without startup archive and each interrupted publication/archive phase are terminal"]
fn macos_parent_launchd_root_partial_publication_or_archive_cannot_retry(){
    for phase in 0..3{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,mut discovery,original)=parent_launchd_fixture(false,true,4,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);proofs.observe(&mut prepared,&parent,&view).unwrap();
        if phase==0{swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);let stop=||if release_launchd_slots(&f,false)[0].exists(){fired.set(true);Err(refused())}else{Ok(())};assert!(swap.apply_launchd_metadata(&stop,&||Ok(())).is_err());assert!(fired.get());}
        else{parent_launchd_apply(&mut swap,false);if phase==2{let old=release_start_names(&f,true);let fired=Cell::new(false);let stop=||if old[0].exists()&&!old[1].exists(){fired.set(true);Err(refused())}else{Ok(())};assert!(swap.archive_start_records(&stop,&||Ok(())).is_err());assert!(fired.get());}}
        let before=parent_jobs_fds(&f);assert!(proofs.observe_launchd(&mut discovery,&parent,&view,&prepared).is_err());assert!(proofs.observe_launchd(&mut discovery,&parent,&view,&prepared).is_err());assert!(proofs.close_launchd(discovery,&parent,&view,&prepared).is_err());assert_eq!(parent_jobs_fds(&f).len()+2,before.len());proofs.close_prepared(prepared,&parent,&view).unwrap();proofs.close(&parent,&view).unwrap();parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated equal-content foreign current or original publication/archive nodes invalidate parent observation"]
fn macos_parent_launchd_root_substituted_physical_records_are_preserved(){
    for role in [0usize,1,4,6,7]{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,mut discovery,original)=parent_launchd_fixture(false,true,4,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);proofs.observe(&mut prepared,&parent,&view).unwrap();parent_launchd_apply(&mut swap,true);let before=parent_jobs_fds(&f);proofs.observe_launchd(&mut discovery,&parent,&view,&prepared).unwrap();
        let path=if role<6{release_launchd_names(&f)[role].clone()}else if role==6{release_launchd_slots(&f,false)[1].clone()}else{release_start_names(&f,true)[0].clone()};retire_replace(&path);let node=fs::metadata(&path).unwrap().ino();
        assert!(proofs.check_launchd(&discovery,&parent,&view,&prepared,&||Ok(())).is_err());assert!(proofs.close_launchd(discovery,&parent,&view,&prepared).is_err());assert_eq!(parent_jobs_fds(&f).len()+2,before.len());assert_eq!(fs::metadata(path).unwrap().ino(),node);proofs.close_prepared(prepared,&parent,&view).unwrap();proofs.close(&parent,&view).unwrap();parent_preparation_broken_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated false canonical source/preparation hashes and job bytes cannot replace future publication semantics"]
fn macos_parent_launchd_root_false_fields_and_job_bytes_are_refused(){
    for role in 0..3{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,mut discovery,original)=parent_launchd_fixture(false,true,0,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);proofs.observe(&mut prepared,&parent,&view).unwrap();parent_launchd_apply(&mut swap,true);
        let path=release_launchd_names(&f)[if role==2{1}else{0}].clone();let bytes=if role==2{b"\x89PNG\r\n".to_vec()}else{let before=String::from_utf8(fs::read(&path).unwrap()).unwrap();let v:serde_json::Value=serde_json::from_str(&before).unwrap();let key=if role==0{"source"}else{"preparation"};let from=format!("\"{key}\":{}",serde_json::to_string(&v[key]).unwrap());let to=format!("\"{key}\":{}",serde_json::to_string(&[7u8;32]).unwrap());assert_eq!(before.matches(&from).count(),1);before.replacen(&from,&to,1).into_bytes()};fs::write(&path,&bytes).unwrap();let before=parent_jobs_fds(&f);
        assert!(proofs.observe_launchd(&mut discovery,&parent,&view,&prepared).is_err());assert!(proofs.close_launchd(discovery,&parent,&view,&prepared).is_err());assert_eq!(parent_jobs_fds(&f).len()+2,before.len());assert_eq!(fs::read(path).unwrap(),bytes);proofs.close_prepared(prepared,&parent,&view).unwrap();proofs.close(&parent,&view).unwrap();parent_preparation_broken_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated symlink/FIFO publication and inserted legacy backup refuse without repair or blocking"]
fn macos_parent_launchd_root_hostile_objects_and_absence_are_preserved(){
    for kind in 0..3{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,mut discovery,original)=parent_launchd_fixture(false,false,0,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);proofs.observe(&mut prepared,&parent,&view).unwrap();parent_launchd_apply(&mut swap,true);let path=if kind==2{release_launchd_slots(&f,false)[3].clone()}else{release_launchd_names(&f)[1].clone()};
        if kind==2{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{fs::remove_file(&path).unwrap();if kind==0{symlink("absent",&path).unwrap();}else{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o644)},0);}}
        let before=parent_jobs_fds(&f);let node=fs::symlink_metadata(&path).unwrap();assert!(proofs.observe_launchd(&mut discovery,&parent,&view,&prepared).is_err());assert!(proofs.close_launchd(discovery,&parent,&view,&prepared).is_err());assert_eq!(parent_jobs_fds(&f).len()+2,before.len());let after=fs::symlink_metadata(&path).unwrap();assert_eq!((node.ino(),node.mode(),node.len()),(after.ino(),after.mode(),after.len()));proofs.close_prepared(prepared,&parent,&view).unwrap();proofs.close(&parent,&view).unwrap();parent_preparation_broken_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated lost guard poisons publication proof but closes every current record and global directory"]
fn macos_parent_launchd_root_guard_failure_closes_owned_descriptions(){
    let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,mut discovery,original)=parent_launchd_fixture(false,true,0,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);proofs.observe(&mut prepared,&parent,&view).unwrap();parent_launchd_apply(&mut swap,true);let before=parent_jobs_fds(&f);proofs.observe_launchd(&mut discovery,&parent,&view,&prepared).unwrap();
    assert!(proofs.check_launchd(&discovery,&parent,&view,&prepared,&||Err(refused())).is_err());assert!(proofs.check_launchd(&discovery,&parent,&view,&prepared,&||Ok(())).is_err());assert!(proofs.close_launchd(discovery,&parent,&view,&prepared).is_err());assert_eq!(parent_jobs_fds(&f).len()+2,before.len());proofs.close_prepared(prepared,&parent,&view).unwrap();proofs.close(&parent,&view).unwrap();parent_code_close(locks,parent,view,swap);
}
