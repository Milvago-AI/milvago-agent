// Native signing authorities are substituted; real copies, moves, hashes,
// retained file descriptions and original parent budgets are exercised.
#[derive(Clone,Default)]
struct ParentCodeControl{bad:std::rc::Rc<Cell<bool>>,binary_bad:std::rc::Rc<Cell<bool>>,zero:std::rc::Rc<Cell<bool>>,close_bad:std::rc::Rc<Cell<bool>>,closed:std::rc::Rc<Cell<usize>>,fds:std::rc::Rc<std::cell::RefCell<Vec<i32>>>,replace_on_close:std::rc::Rc<std::cell::RefCell<Option<std::path::PathBuf>>>}
struct ParentCodeObservation{files:Vec<(std::path::PathBuf,File,Vec<u8>,u64,u64)>,control:ParentCodeControl}
impl ParentCodeObservation{
    fn open(f:&Fixture,control:ParentCodeControl)->Self{
        use std::os::fd::AsRawFd;
        let mut files=Vec::new();
        for(p,input)in [(f.path().join("Milvago Review.app/Contents/MacOS/milvago-macos-review"),rb_source(f).join(RI_FILES[1])),(ab_bundle(f).join("Contents/MacOS/milvago-safari-app"),ab_source(f).join("Contents/MacOS/milvago-safari-app"))]{
            let bytes=fs::read(input).unwrap();assert_eq!(bytes.len(),4096);let file=File::open(&p).unwrap();let m=file.metadata().unwrap();control.fds.borrow_mut().push(file.as_raw_fd());files.push((p,file,bytes,m.dev(),m.ino()));
        }
        Self{files,control}
    }
}
impl release_parent::code::Observation for ParentCodeObservation{
    fn binary(&self,_:&milvago_macos_artifact_identity::ExpectedInstalledBinary)->Result<()>{if self.control.binary_bad.get(){Err(refused())}else{Ok(())}}
    fn check(&self)->Result<()>{
        use std::os::unix::fs::FileExt;
        if self.control.bad.get(){return Err(refused());}
        for(p,file,bytes,dev,ino)in &self.files{
            let a=fs::symlink_metadata(p)?;let m=file.metadata()?;
            if !a.is_file()||(a.dev(),a.ino())!=(*dev,*ino)||(m.dev(),m.ino())!=(*dev,*ino)||m.len()!=bytes.len()as u64{return Err(refused());}
            let mut actual=vec![0;bytes.len()];file.read_exact_at(&mut actual,0)?;if &actual!=bytes{return Err(refused());}
        }Ok(())
    }
    fn revalidate(&mut self)->Result<()>{self.check()}
    fn witness(&self)->Result<[u8;32]>{self.check()?;Ok(if self.control.zero.get(){[0;32]}else{[71;32]})}
    fn close(self)->Result<()>{
        let checked=self.check();let mut closed=Ok(());for(_,file,_,_,_)in self.files{closed=closed.and(files::close(file));}
        if let Some(path)=self.control.replace_on_close.borrow_mut().take(){retire_replace(&path);}
        self.control.closed.set(self.control.closed.get()+1);checked.and(closed).and(if self.control.close_bad.get(){Err(refused())}else{Ok(())})
    }
}
fn parent_code_fixture(short:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_code_fixture_metadata(short,false)
}
fn parent_code_fixture_metadata(short:Option<std::time::Duration>,metadata:bool)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    parent_code_fixture_capture(short,metadata,|_,_,_,_,_|{})
}
fn parent_code_fixture_capture(short:Option<std::time::Duration>,metadata:bool,before:impl FnOnce(&Fixture,&Source,uuid::Uuid,ObservationBudget,runtime::PublicationBudget))->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap){
    let capture=std::cell::RefCell::new(None);
    let(f,locks,mut swap,parts,operation)=release_binary_fixture_coordinator_observed(true,true,metadata,false,false,false,false,false,None,0,|f,i,op|{
        let current=i.runtime_binding.replacement().unwrap().requests().unwrap().1;
        let locks=[i._enrollment_lock.try_clone().unwrap(),i._state_lock.try_clone().unwrap()];
        let source=successor_historical_source(f,&current,&locks).unwrap();for lock in locks{files::close(lock).unwrap();}
        let mut observation=ObservationBudget::capture(&source).unwrap();
        if let Some(limit)=short{observation.started=BootstrapBudget::from_started(Instant::now(),limit).unwrap();}
        let publication=source.runtime_binding.replacement().unwrap().budget(source.operation()).unwrap();
        let expected=source.runtime_binding.successor_requirements(&current).unwrap();let view=release_parent::View::capture_pair(&source,op,expected,observation,publication).unwrap();before(f,&source,op,observation,publication);
        let Source{identity,policy}=source;policy.close().unwrap();*capture.borrow_mut()=Some((identity,view));
    },|_,_|{let mut value=capture.borrow_mut();let(i,v)=value.as_mut().unwrap();v.observe_prepared(i).unwrap();});
    let(parent,mut view)=capture.into_inner().unwrap();view.observe_applied(&parent).unwrap();
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||view.check(&parent)).unwrap();swap.apply_binaries(&|_|Ok(()),&||view.check(&parent),&||Ok(())).unwrap();
    release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||view.check(&parent)).unwrap();swap.apply_review(&|_|Ok(()),&||view.check(&parent),&||Ok(())).unwrap();
    release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||view.check(&parent)).unwrap();swap.apply_application(&|_|Ok(()),&||view.check(&parent),&||Ok(())).unwrap();
    (f,locks,parent,view,swap)
}
fn parent_code_close(locks:[File;2],parent:Identity,mut view:release_parent::View,mut swap:release_runtime::RuntimeSwap){
    swap.rollback(&||view.check(&parent),&||Ok(())).unwrap();view.observe_restored(&parent).unwrap();parent_view_close(locks,parent,view,swap);
}
fn parent_code_closed(control:&ParentCodeControl){
    assert_eq!(control.closed.get(),1);for fd in control.fds.borrow().iter(){assert_eq!(unsafe{libc::fcntl(*fd,libc::F_GETFD)},-1);assert_eq!(std::io::Error::last_os_error().raw_os_error(),Some(libc::EBADF));}
}
#[test]#[ignore="isolated actual new installed pair and bundle descriptors are reobserved by the old parent"]
fn macos_parent_code_root_independent_new_code_and_checked_close(){
    let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();
    let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
    let witness=code.revalidate(&view,&||Ok(())).unwrap();assert_ne!(witness,[0;32]);assert_eq!(code.revalidate(&view,&||Ok(())).unwrap(),witness);code.check(&view,&||Ok(())).unwrap();
    code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);let called=Cell::new(false);
    assert!(release_parent::code::Retained::<ParentCodeObservation>::open(&view,&parent,|_|{called.set(true);Err(refused())},&||Ok(())).is_err());assert!(!called.get());
    parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated code cannot be observed before the parent accepts actual applied runtime names"]
fn macos_parent_code_root_requires_applied_parent_phase_before_factory(){
    let(_f,locks,parent,view,swap)=parent_view_fixture();let called=Cell::new(false);
    let result=release_parent::code::Retained::<ParentCodeObservation>::open(&view,&parent,|_|{called.set(true);Err(refused())},&||Ok(()));
    assert!(result.is_err());assert!(!called.get());parent_view_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated same-byte foreign installed inode never replaces the parent's retained executable"]
fn macos_parent_code_root_foreign_binary_inode_is_refused(){
    let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();
    let code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();retire_replace(&jobs_agent(&f));
    assert!(code.check(&view,&||Ok(())).is_err());assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);
    assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated same-byte Review or App replacement cannot replace the parent's retained bundle observation"]
fn macos_parent_code_root_foreign_bundle_inode_is_refused(){
    for application in [false,true]{
        let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();
        let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        let path=if application{ab_bundle(&f).join("Contents/MacOS/milvago-safari-app")}else{f.path().join("Milvago Review.app/Contents/MacOS/milvago-macos-review")};retire_replace(&path);
        assert!(code.revalidate(&view,&||Ok(())).is_err());assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated PNG, missing and symlink executables are refused without production or repair"]
fn macos_parent_code_root_hostile_binary_is_never_repaired(){
    for kind in 0..3{
        let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();let path=jobs_agent(&f);let bytes=fs::read(&path).unwrap();
        match kind{0=>fs::write(&path,b"\x89PNG\r\n").unwrap(),1=>fs::remove_file(&path).unwrap(),_=>{fs::remove_file(&path).unwrap();symlink("missing",&path).unwrap();}}
        assert!(release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).is_err());parent_code_closed(&ctl);
        if kind==0{assert_eq!(fs::read(&path).unwrap(),b"\x89PNG\r\n");}else if kind==1{assert!(!path.exists());}else{assert!(fs::symlink_metadata(&path).unwrap().is_symlink());}
        assert_ne!(fs::read(&path).ok(),Some(bytes));assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
#[test]#[ignore="isolated failed native validity or bundle guard cannot be restored into a successful observation"]
fn macos_parent_code_root_observer_and_guard_errors_are_terminal(){
    for mode in 0..3{
        let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();
        let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        if mode==0{ctl.bad.set(true);}else if mode==1{ctl.binary_bad.set(true);}else{ctl.zero.set(true);}
        assert!(code.revalidate(&view,&||Ok(())).is_err());ctl.bad.set(false);ctl.binary_bad.set(false);ctl.zero.set(false);
        assert!(code.check(&view,&||Ok(())).is_err());assert!(code.revalidate(&view,&||Ok(())).is_err());assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated original guard loss is remembered and a close failure is never hidden by valid files"]
fn macos_parent_code_root_guard_loss_and_close_error_cannot_succeed(){
    for close in [false,true]{
        let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();
        let code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        if close{ctl.close_bad.set(true);}else{assert!(code.check(&view,&||Err(refused())).is_err());assert!(code.check(&view,&||Ok(())).is_err());}
        assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated original parent ceiling survives code observation and is not renewed"]
fn macos_parent_code_root_original_budget_expiry_is_terminal(){
    let(f,locks,parent,view,swap)=parent_code_fixture(Some(std::time::Duration::from_secs(6)));let ctl=ParentCodeControl::default();
    let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
    std::thread::sleep(std::time::Duration::from_millis(6100));assert!(code.revalidate(&view,&||Ok(())).is_err());assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);
    swap.close().unwrap();assert!(view.close().is_err());parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated parent callbacks keep code across independent scoped mutable View borrows without a self-reference"]
fn macos_parent_code_root_scoped_callbacks_keep_the_original_code(){
    let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();
    let views=std::cell::RefCell::new(view);let code=std::cell::RefCell::new(None);let identity=&parent;
    let observe_code=||->Result<()>{let view=views.borrow();*code.borrow_mut()=Some(release_parent::code::Retained::open(&view,identity,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(()))?);Ok(())};
    let observe_metadata=||->Result<[u8;32]>{let mut view=views.borrow_mut();let phase:&mut release_parent::View=&mut view;phase.check(identity)?;code.borrow_mut().as_mut().ok_or_else(refused)?.revalidate(phase,&||Ok(()))};
    observe_code().unwrap();let first=observe_metadata().unwrap();assert_eq!(first,observe_metadata().unwrap());
    code.into_inner().unwrap().close(&views.borrow(),&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,views.into_inner(),swap);
}
#[test]#[ignore="isolated a different actual parent View cannot rebind retained code or renew its original scope"]
fn macos_parent_code_root_foreign_parent_view_is_refused(){
    let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();
    let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
    let(_other,other_locks,other_parent,other_view,other_swap)=parent_code_fixture(None);
    assert!(code.revalidate(&other_view,&||Ok(())).is_err());assert!(code.check(&view,&||Ok(())).is_err());assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);
    parent_code_close(other_locks,other_parent,other_view,other_swap);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated extra executable-directory entries are refused at capture without opening or removing them"]
fn macos_parent_code_root_extra_binary_entries_are_refused(){
    for kind in 0..4{
        let(f,locks,parent,view,swap)=parent_code_fixture(None);let ctl=ParentCodeControl::default();let path=f.path().join("bin/foreign");
        match kind{0=>fs::write(&path,b"\x89PNG\r\n").unwrap(),1=>fs::create_dir(&path).unwrap(),2=>symlink("missing",&path).unwrap(),_=>{let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o600)},0);}}
        let before=fs::symlink_metadata(&path).unwrap();
        assert!(release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).is_err());parent_code_closed(&ctl);
        let after=fs::symlink_metadata(&path).unwrap();assert_eq!((after.dev(),after.ino(),after.mode(),after.len()),(before.dev(),before.ino(),before.mode(),before.len()));
        assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
    }
}
