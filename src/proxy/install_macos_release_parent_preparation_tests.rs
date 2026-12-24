// Real producers, two independent owned service reads and physical records.
// Apple code/user/peer authorities remain substituted by the Linux fixtures.
fn parent_preparation_fixture(tls:bool,old:bool,short:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,release_parent::metadata::Layouts,release_parent::metadata::Components,release_parent::metadata::ReadContext,release_parent::metadata::Preparation,crate::proxy::clock::Cap){
    let held=std::cell::RefCell::new(None);
    let(f,locks,parent,view,swap)=parent_context_fixture_preparation(tls,short,true,old,|f,source,op,observation,publication|{
        let(capture,_)=crate::proxy::clock::Capture::fixture(1).unwrap();let original=capture.cap(std::time::Duration::from_secs(180)).unwrap();
        let next=source.runtime_binding.replacement().unwrap().requests().unwrap().1;let expected=source.runtime_binding.successor_requirements(&next).unwrap();
        let layouts=release_parent::metadata::capture_layouts(source,op,&expected,observation,publication,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let global=release_parent::metadata::capture_components(source,op,&expected,observation,publication,&||Ok(())).unwrap();
        let context=release_parent::metadata::capture_read_context(source,op,&expected,observation,publication,|_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),&||Ok(())).unwrap();
        let before=parent_jobs_fds(f);let prepared=release_parent::metadata::capture_preparation(source,op,&expected,observation,publication,&||Ok(())).unwrap();assert_eq!(parent_jobs_fds(f),before);
        *held.borrow_mut()=Some((layouts,global,context,prepared,original));
    });let(layouts,global,context,prepared,original)=held.into_inner().unwrap();(f,locks,parent,view,swap,layouts,global,context,prepared,original)
}
struct ParentPreparationProofs<'i,'c>{ctl:ParentCodeControl,code:release_parent::code::Retained<'i,ParentCodeObservation>,jobs:release_parent::metadata::Jobs<'i>,layouts:release_parent::metadata::Layouts,global:release_parent::metadata::Components,service:release_parent::metadata::ParentService<'c>}
impl<'i,'c> ParentPreparationProofs<'i,'c>{
    fn open(f:&Fixture,parent:&'i Identity,view:&release_parent::View,swap:&mut release_runtime::RuntimeSwap,mut layouts:release_parent::metadata::Layouts,mut global:release_parent::metadata::Components,context:release_parent::metadata::ReadContext,original:&'c crate::proxy::clock::Cap,tls:bool)->Self{
        let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(view,parent,|_|Ok(ParentCodeObservation::open(f,ctl.clone())),&||Ok(())).unwrap();
        layouts.observe(parent,view,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let jobs=release_parent::metadata::observe_jobs(view,parent,&mut code,&||Ok(())).unwrap();
        swap.prepare_component_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_component_metadata(&||Ok(()),&||Ok(())).unwrap();
        global.observe(parent,view,&mut code,&jobs,&layouts,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let mut launcher=ParentServiceLauncher::new(f,if tls{"nonce-parent-tls"}else{"nonce-parent-no-tls"});
        let service=context.observe(parent,view,&mut code,original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).unwrap();parent_service_oracle(f,launcher.proof.unwrap());
        release_ready_observe(f,swap,tls,if tls{"nonce-release-tls"}else{"nonce-release-no-tls"});
        assert_eq!(service.witness(parent,view,&code,&||Ok(())).unwrap(),swap.service_facts(&||Ok(()),&||Ok(())).unwrap());
        Self{ctl,code,jobs,layouts,global,service}
    }
    fn observe(&mut self,prepared:&mut release_parent::metadata::Preparation,i:&Identity,v:&release_parent::View)->Result<()>{prepared.observe(i,v,&mut self.code,&self.jobs,&self.layouts,&self.global,&self.service,&|uid|Ok(review_identity(uid)),&||Ok(()))}
    fn check(&self,prepared:&release_parent::metadata::Preparation,i:&Identity,v:&release_parent::View,guard:&impl Fn()->Result<()>)->Result<()>{prepared.check(i,v,&self.code,&self.jobs,&self.layouts,&self.global,&self.service,&|uid|Ok(review_identity(uid)),guard)}
    fn close_prepared(&self,prepared:release_parent::metadata::Preparation,i:&Identity,v:&release_parent::View)->Result<()>{prepared.close(i,v,&self.code,&self.jobs,&self.layouts,&self.global,&self.service,&|uid|Ok(review_identity(uid)),&||Ok(()))}
    fn witness(&self,prepared:&release_parent::metadata::Preparation,i:&Identity,v:&release_parent::View)->Result<[u8;32]>{prepared.witness(i,v,&self.code,&self.jobs,&self.layouts,&self.global,&self.service,&|uid|Ok(review_identity(uid)),&||Ok(()))}
    fn close(self,i:&Identity,v:&release_parent::View)->Result<()>{
        let a=self.service.close(i,v,&self.code,&||Ok(()));let b=self.global.close(i,v,&self.code,&self.jobs,&self.layouts,&|uid|Ok(review_identity(uid)),&||Ok(()));
        let c=self.jobs.close(v,&||Ok(()));let d=self.layouts.close(i,v,&|uid|Ok(review_identity(uid)),&||Ok(()));let e=self.code.close(v,&||Ok(()));parent_code_closed(&self.ctl);a.and(b).and(c).and(d).and(e)
    }
}
fn parent_preparation_apply(swap:&mut release_runtime::RuntimeSwap){swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();}
fn parent_preparation_broken_close(locks:[File;2],parent:Identity,view:release_parent::View,swap:release_runtime::RuntimeSwap){assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}}
#[test]#[ignore="isolated old-parent expected preparation equals actual current producer with and without TLS and old records"]
fn macos_parent_preparation_root_real_records_bind_both_service_observers(){
    for tls in [false,true]{for old in [false,true]{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(tls,old,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,tls);parent_preparation_apply(&mut swap);let before=parent_jobs_fds(&f);
        proofs.observe(&mut prepared,&parent,&view).unwrap();assert_eq!(parent_jobs_fds(&f).len(),before.len()+2);proofs.check(&prepared,&parent,&view,&||Ok(())).unwrap();let witness=proofs.witness(&prepared,&parent,&view).unwrap();assert_eq!(witness,swap.preparation_witness(&||Ok(()),&||Ok(())).unwrap());
        proofs.close_prepared(prepared,&parent,&view).unwrap();assert_eq!(parent_jobs_fds(&f),before);proofs.close(&parent,&view).unwrap();parent_code_close(locks,parent,view,swap);
    }}
}
#[test]#[ignore="isolated old or partially moved preparation cannot be adopted or retried"]
fn macos_parent_preparation_root_incomplete_moves_are_terminal(){
    for partial in [false,true]{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(false,true,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);
        if partial{swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);let stop=||if f.installation().join(".release-preparation-intent.original").exists()&&!f.installation().join(".release-preparation-complete.original").exists(){fired.set(true);Err(refused())}else{Ok(())};assert!(swap.apply_preparation_metadata(&stop,&||Ok(())).is_err());assert!(fired.get());}
        let before=parent_jobs_fds(&f);assert!(proofs.observe(&mut prepared,&parent,&view).is_err());assert!(proofs.observe(&mut prepared,&parent,&view).is_err());assert!(proofs.close_prepared(prepared,&parent,&view).is_err());assert_eq!(parent_jobs_fds(&f),before);proofs.close(&parent,&view).unwrap();parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated same-byte foreign current or original preparation nodes invalidate the captured proof"]
fn macos_parent_preparation_root_foreign_physical_records_are_refused(){
    for name in ["installation-preparation.intent.json","installation-preparation.complete.json",".release-preparation-complete.original"]{
        let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(true,true,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,true);parent_preparation_apply(&mut swap);let before=parent_jobs_fds(&f);proofs.observe(&mut prepared,&parent,&view).unwrap();let path=f.installation().join(name);retire_replace(&path);let node=fs::metadata(&path).unwrap().ino();
        assert!(proofs.check(&prepared,&parent,&view,&||Ok(())).is_err());assert!(proofs.close_prepared(prepared,&parent,&view).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(path).unwrap().ino(),node);proofs.close(&parent,&view).unwrap();parent_preparation_broken_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated a forged future release or archived service digest cannot replace the measured completion"]
fn macos_parent_preparation_root_false_semantic_fields_are_preserved(){
    for intent in [false,true]{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(false,true,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);let path=f.installation().join(if intent{"installation-preparation.intent.json"}else{"installation-preparation.complete.json"});let original_bytes=String::from_utf8(fs::read(&path).unwrap()).unwrap();let value:serde_json::Value=serde_json::from_str(&original_bytes).unwrap();let key=if intent{"release"}else{"service"};let from=format!("\"{key}\":{}",serde_json::to_string(&value[key]).unwrap());let to=format!("\"{key}\":{}",serde_json::to_string(&[7u8;32]).unwrap());assert_eq!(original_bytes.matches(&from).count(),1);let bytes=original_bytes.replacen(&from,&to,1).into_bytes();fs::write(&path,&bytes).unwrap();let before=parent_jobs_fds(&f);
        assert!(proofs.observe(&mut prepared,&parent,&view).is_err());assert!(proofs.close_prepared(prepared,&parent,&view).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::read(path).unwrap(),bytes);proofs.close(&parent,&view).unwrap();parent_preparation_broken_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated PNG symlink and FIFO preparation are refused without blocking repair or retained descriptors"]
fn macos_parent_preparation_root_hostile_objects_are_preserved(){
    for kind in 0..3{let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(false,false,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);let path=preparation_complete(&f);
        if kind==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{fs::remove_file(&path).unwrap();if kind==1{symlink("absent",&path).unwrap();}else{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);}}
        let before=parent_jobs_fds(&f);let node=fs::symlink_metadata(&path).unwrap();assert!(proofs.observe(&mut prepared,&parent,&view).is_err());assert!(proofs.close_prepared(prepared,&parent,&view).is_err());assert_eq!(parent_jobs_fds(&f),before);let after=fs::symlink_metadata(&path).unwrap();assert_eq!((node.ino(),node.mode(),node.len()),(after.ino(),after.mode(),after.len()));proofs.close(&parent,&view).unwrap();parent_preparation_broken_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated restored guard cannot erase failure and all captured preparation descriptions close"]
fn macos_parent_preparation_root_guard_failure_stays_terminal(){
    let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(true,true,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,true);parent_preparation_apply(&mut swap);let before=parent_jobs_fds(&f);proofs.observe(&mut prepared,&parent,&view).unwrap();
    assert!(proofs.check(&prepared,&parent,&view,&||Err(refused())).is_err());assert!(proofs.check(&prepared,&parent,&view,&||Ok(())).is_err());assert!(proofs.close_prepared(prepared,&parent,&view).is_err());assert_eq!(parent_jobs_fds(&f),before);proofs.close(&parent,&view).unwrap();parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated original observation ceiling still applies after both real service reads and final closes"]
fn macos_parent_preparation_root_original_expiry_cannot_be_renewed(){
    let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(false,true,Some(std::time::Duration::from_secs(12)));let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);let before=parent_jobs_fds(&f);proofs.observe(&mut prepared,&parent,&view).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(12100));assert!(proofs.check(&prepared,&parent,&view,&||Ok(())).is_err());assert!(proofs.close_prepared(prepared,&parent,&view).is_err());assert_eq!(parent_jobs_fds(&f),before);assert!(proofs.close(&parent,&view).is_err());swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated legacy preparation absence never adopts a newly inserted original backup"]
fn macos_parent_preparation_root_original_absence_cannot_be_rebound(){
    let(f,locks,parent,view,mut swap,layouts,global,context,mut prepared,original)=parent_preparation_fixture(false,false,None);let mut proofs=ParentPreparationProofs::open(&f,&parent,&view,&mut swap,layouts,global,context,&original,false);parent_preparation_apply(&mut swap);let path=f.installation().join(".release-preparation-complete.original");fs::write(&path,b"\x89PNG\r\n").unwrap();let before=parent_jobs_fds(&f);
    assert!(proofs.observe(&mut prepared,&parent,&view).is_err());assert!(proofs.close_prepared(prepared,&parent,&view).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::read(path).unwrap(),b"\x89PNG\r\n");proofs.close(&parent,&view).unwrap();parent_preparation_broken_close(locks,parent,view,swap);
}
