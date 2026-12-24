// Real private payload copy and original Root Source; native signatures stay explicit stand-ins.
struct PackageFixture { inner:Option<package::Package>,directory:tempfile::TempDir }
impl std::ops::Deref for PackageFixture { type Target=package::Package;fn deref(&self)->&Self::Target { self.inner.as_ref().unwrap() } }
impl PackageFixture { fn close(mut self)->Result<()> { self.inner.take().unwrap().close() } }
fn package_take(f:&Fixture)->PackageFixture { package_take_in(f,f.path().parent().unwrap()) }
fn package_take_in(f:&Fixture,parent:&std::path::Path)->PackageFixture {
    let directory=tempfile::Builder::new().prefix("initial-package-").tempdir_in(parent).unwrap();
    let outer=directory.path().to_owned();let payload=outer.join("Payload");fs::create_dir(&payload).unwrap();
    for path in [&outer,&payload] { fs::set_permissions(path,fs::Permissions::from_mode(0o700)).unwrap(); }
    let name=if crate::extension_update::EDITION=="community" { "milvago-browser-agent" } else { "milvago-commercial-bridge" };
    fs::copy(f.installation().join("binary-source").join(name),outer.join(name)).unwrap();
    fs::set_permissions(outer.join(name),fs::Permissions::from_mode(0o755)).unwrap();
    for name in ["binary-source","review-source","application-source"] { fs::rename(f.installation().join(name),payload.join(name)).unwrap(); }
    let inner=package::Package::open(RootDirectory::fixture(&outer,true).unwrap(),RootDirectory::fixture(&payload,true).unwrap()).unwrap();
    PackageFixture { inner:Some(inner),directory }
}
fn package_parts(source:&Source,pkg:&package::Package)->files::release_store::Parts { pkg.fixture_parts(source).unwrap() }
fn package_deliver(f:&Fixture,pkg:&package::Package,finish:impl FnOnce(&mut dyn FnMut()->Result<(Account,String)>)->Result<()>)->Result<package::Budget> {
    let source=f.source()?;let parts=package_parts(&source,pkg);
    let result=package::with_delivery(&source,pkg,&mut ||Ok((ACCOUNT,MACHINE.into())),|_|Ok(StageObservation { parts }),finish);
    let closed=source.finish();match result { Ok(((),budget))=>{closed?;budget.check()?;Ok(budget)},Err(error)=>{let _=closed;Err(error)} }
}
#[test]#[ignore="isolated payload delivery preserves the complete install origin"]
fn macos_package_install_root_delivery_uses_the_full_install_clock_without_rearming(){
    let f=co_fixture();let pkg=package_take(&f);let mut source=f.source().unwrap();
    let original=complete_spent(31);source.identity.started=original.started;source.identity.operation_limit=original.limit();
    let expected=package_parts(&source,&pkg);let observed=Cell::new(0);
    let ((),retained)=package::with_delivery(&source,&pkg,&mut ||{observed.set(observed.get()+1);Ok((ACCOUNT,MACHINE.into()))},
        |_|Ok(StageObservation{parts:expected}),|observe|{
            observe()?;source.check()?;assert_eq!(source.operation().deadline,original.deadline);Ok(())
        }).unwrap();
    assert!(observed.get()>1);assert_eq!(package_parts(&source,&pkg),expected);
    for name in ["binary-source","review-source","application-source"]{assert!(f.installation().join(name).is_dir());}
    source.finish().unwrap();retained.check().unwrap();pkg.close().unwrap();original.check().unwrap();
}
#[test]#[ignore="isolated first-install payload then same-object retry"]
fn macos_package_install_root_delivers_then_retries_without_runtime_change() {
    let f=co_fixture();let pkg=package_take(&f);let runtime=fs::read(f.path().join("runtime.json")).unwrap();
    package_deliver(&f,&pkg,|observe|{observe()?;Ok(())}).unwrap();
    let receipt=f.installation().join("package-source.complete.json");let original=(fs::metadata(&receipt).unwrap().ino(),fs::read(&receipt).unwrap());
    package_deliver(&f,&pkg,|observe|{observe()?;Ok(())}).unwrap();
    assert_eq!(original,(fs::metadata(&receipt).unwrap().ino(),fs::read(&receipt).unwrap()));assert_eq!(runtime,fs::read(f.path().join("runtime.json")).unwrap());
    for name in ["binary-source","review-source","application-source"] { assert!(f.installation().join(name).is_dir()); }
    pkg.close().unwrap();
}
#[test]#[ignore="isolated package rejects extra and linked source files before intent"]
fn macos_package_install_root_rejects_foreign_inventory() {
    for kind in 0..3 {
        let f=co_fixture();let pkg=package_take(&f);let root=pkg.directory.path().join("Payload");
        if kind==0 { fs::write(root.join("foreign"),b"x").unwrap(); }
        else {
            let name=if crate::extension_update::EDITION=="community" { "milvago-browser-agent" } else { "milvago-commercial-bridge" };
            let path=root.join("binary-source").join(name);let other=f.path().join("link-target");
            if kind==1 { fs::hard_link(&path,other).unwrap(); }
            else { fs::rename(&path,&other).unwrap();std::os::unix::fs::symlink(other,path).unwrap(); }
        }
        let source=f.source().unwrap();
        assert!(package::with_delivery(&source,&pkg,&mut ||Ok((ACCOUNT,MACHINE.into())),|_|->Result<StageObservation>{panic!("native reached")},|_|->Result<()>{panic!("finish reached")}).is_err());
        assert!(!f.installation().join("package-source.intent.json").exists());source.finish().unwrap();pkg.close().unwrap();
    }
}
#[test]#[ignore="isolated package Agent must match the enrolled release before effects"]
fn macos_package_install_root_requires_exact_helper() {
    let f=co_fixture();let mut pkg=package_take(&f);let source=f.source().unwrap();let name=if crate::extension_update::EDITION=="community" { "milvago-browser-agent" } else { "milvago-commercial-bridge" };
    pkg.inner.take().unwrap().close().unwrap();fs::write(pkg.directory.path().join(name),vec![99;4096]).unwrap();fs::set_permissions(pkg.directory.path().join(name),fs::Permissions::from_mode(0o755)).unwrap();
    pkg.inner=Some(package::Package::open(RootDirectory::fixture(pkg.directory.path(),true).unwrap(),RootDirectory::fixture(&pkg.directory.path().join("Payload"),true).unwrap()).unwrap());
    assert!(package::with_delivery(&source,&pkg,&mut ||Ok((ACCOUNT,MACHINE.into())),|_|->Result<StageObservation>{panic!("native reached")},|_|->Result<()>{panic!("finish reached")}).is_err());
    assert!(!f.installation().join("package-source.intent.json").exists());source.finish().unwrap();pkg.close().unwrap();
}
#[test]#[ignore="isolated existing intake is preserved before intention"]
fn macos_package_install_root_never_overwrites_existing_intake() {
    let f=co_fixture();let pkg=package_take(&f);let path=f.installation().join("binary-source");fs::create_dir(&path).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o700)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(package_deliver(&f,&pkg,|_|panic!("finish reached")).is_err());
    assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert!(!f.installation().join("package-source.intent.json").exists());pkg.close().unwrap();
}
#[test]#[ignore="isolated interrupted initial copy is preserved and not adopted"]
fn macos_package_install_root_interrupted_copy_cannot_resume_as_complete() {
    let f=co_fixture();let pkg=package_take(&f);let name=if crate::extension_update::EDITION=="community" { "milvago-browser-agent" } else { "milvago-commercial-bridge" };
    let path=pkg.directory.path().join("Payload/binary-source").join(name);
    let source=f.source().unwrap();let parts=package_parts(&source,&pkg);source.finish().unwrap();
    let attempt=||{
        let source=f.source().unwrap();let result=package::with_delivery(&source,&pkg,&mut ||Ok((ACCOUNT,MACHINE.into())),|_|Ok(StageObservation{parts}),|_|->Result<()>{panic!("finish reached")});
        let _=source.finish();result
    };
    files::release_store::fixture_after_read(move||replace_root_record(&path));
    assert!(attempt().is_err());assert!(files::release_store::fixture_read_hook_empty());
    assert!(f.installation().join("package-source.intent.json").exists());assert!(!f.installation().join("package-source.complete.json").exists());
    assert!(attempt().is_err());pkg.close().unwrap();
}
#[test]#[ignore="isolated native refusal prevents finalization and completion receipt"]
fn macos_package_install_root_native_refusal_stops_finalization() {
    let f=co_fixture();let pkg=package_take(&f);let source=f.source().unwrap();
    assert!(package::with_delivery(&source,&pkg,&mut ||Ok((ACCOUNT,MACHINE.into())),|_|->Result<StageObservation>{Err(refused())},|_|->Result<()>{panic!("finish reached")}).is_err());
    assert!(f.installation().join("package-source.intent.json").exists());assert!(!f.installation().join("package-source.complete.json").exists());source.finish().unwrap();
    assert!(package_deliver(&f,&pkg,|_|panic!("finish reached")).is_err());pkg.close().unwrap();
}
#[test]#[ignore="isolated receipt identity retained during finalization callback"]
fn macos_package_install_root_retains_receipt_through_finish() {
    let f=co_fixture();let pkg=package_take(&f);
    assert!(package_deliver(&f,&pkg,|observe|{replace_root_record(&f.installation().join("package-source.complete.json"));observe()?;Ok(())}).is_err(),"PACKAGE_RECEIPT_RETAINED_THROUGH_FINISH");pkg.close().unwrap();
}
#[test]#[ignore="isolated source identity retained during finalization callback"]
fn macos_package_install_root_retains_payload_through_finish() {
    let f=co_fixture();let pkg=package_take(&f);let name=if crate::extension_update::EDITION=="community" { "milvago-browser-agent" } else { "milvago-commercial-bridge" };
    assert!(package_deliver(&f,&pkg,|observe|{replace_root_record(&pkg.directory.path().join("Payload/binary-source").join(name));observe()?;Ok(())}).is_err());pkg.close().unwrap();
}
#[test]#[ignore="isolated retained package guards reject in-place metadata and inventory drift"]
fn macos_package_install_root_observer_rejects_changed_nodes_before_returning_identity() {
    for kind in 0..4 {
        let f=co_fixture();let pkg=package_take(&f);
        let root=pkg.directory.path().join("Payload");
        let name=if crate::extension_update::EDITION=="community" { "milvago-browser-agent" } else { "milvago-commercial-bridge" };
        let path=root.join("binary-source").join(name);
        assert!(package_deliver(&f,&pkg,|observe|{
            match kind {
                0=>{fs::set_permissions(&path,fs::Permissions::from_mode(0o640))?;},
                1=>{fs::write(&path,b"changed in place")?;},
                2=>{fs::write(root.join("foreign"),b"unexpected")?;},
                _=>{let other=f.path().join("retained-link");fs::hard_link(&path,other)?;},
            }
            assert!(observe().is_err(),"changed package must be refused before returning machine identity");
            Err(refused())
        }).is_err());
        assert!(f.installation().join("package-source.complete.json").is_file());
        pkg.close().unwrap();
    }
}
#[test]#[ignore="isolated package legacy durable witnesses are preserved and refused"]
fn macos_package_install_root_refuses_legacy_package_receipt_without_adoption() {
    for name in ["package-source.intent.json","package-source.complete.json"] {
        let f=co_fixture();let pkg=package_take(&f);
        package_deliver(&f,&pkg,|_|Ok(())).unwrap();
        let path=f.installation().join(name);let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(value["schema"],2);value["schema"]=serde_json::json!(1);
        let changed=serde_json::to_vec(&value).unwrap();fs::write(&path,&changed).unwrap();let inode=fs::metadata(&path).unwrap().ino();
        assert!(package_deliver(&f,&pkg,|_|panic!("legacy record reached finalization")).is_err());
        assert_eq!(fs::read(&path).unwrap(),changed);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);
        pkg.close().unwrap();
    }
}
#[test]#[ignore="isolated inherited file bound precedes initial delivery"]
fn macos_package_install_root_file_limit_precedes_intent() {
    struct Restore(libc::rlimit);impl Drop for Restore { fn drop(&mut self){assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&self.0)},0);} }
    let f=co_fixture();let pkg=package_take(&f);let source=f.source().unwrap();let parts=package_parts(&source,&pkg);let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut old)},0);let restore=Restore(old);
    assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&libc::rlimit{rlim_cur:32,rlim_max:old.rlim_max})},0);
    assert!(package::with_delivery(&source,&pkg,&mut ||Ok((ACCOUNT,MACHINE.into())),|_|Ok(StageObservation{parts}),|_|->Result<()>{panic!("finish reached")}).is_err());drop(restore);
    assert!(!f.installation().join("package-source.intent.json").exists());source.finish().unwrap();pkg.close().unwrap();
}
#[test]#[ignore="isolated nonzero Root effective group is normalized only for new entries"]
fn macos_package_install_root_normalizes_new_group() {
    struct Restore(libc::gid_t);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setegid(self.0)},0);}}
    let f=co_fixture();let pkg=package_take(&f);let restore=Restore(unsafe{libc::getegid()});assert_eq!(unsafe{libc::setegid(80)},0);
    package_deliver(&f,&pkg,|observe|{observe()?;Ok(())}).unwrap();
    for name in ["binary-source","review-source","application-source","package-source.intent.json","package-source.complete.json"] { assert_eq!(fs::metadata(f.installation().join(name)).unwrap().gid(),0); }
    drop(restore);pkg.close().unwrap();
}
#[test]#[ignore="isolated initial HTTPS and actual finalization consume external package delivery"]
fn macos_package_install_root_complete_uses_external_payload() {
    let f=CompleteFixture::new();let fixture=&f.enrollment.fixture;let pkg=package_take_in(fixture,&f.host.borrow().parent);
    let manager=StartManager::new(fixture);let stages=CoCtl::default();let checks=FlowChecks::default();let control=CompleteCtl::default();
    let input=preparation_input(false);let bytes=f.bytes(&input);let budget=CompleteFixture::fresh_budget();let mut host=f.host.borrow_mut();host.active=false;
    let parent=RootDirectory::fixture(&host.parent,false).unwrap();let mut package_budget=None;
    complete::perform(parent,&bytes,budget,CompleteHost{inner:&mut host,control},|source,input,observe|{
        complete_store_locked(fixture);let parts=package_parts(source,&pkg);
        let observed=serde_json::to_vec(&serde_json::json!({"uid":source.account.uid,"gid":source.account.gid,"user":source.account.user_record,"group":source.account.group_record}))?;
        let identity=fixture.path().join("fixture-account.json");fs::write(&identity,observed)?;fs::set_permissions(identity,fs::Permissions::from_mode(0o644))?;
        let (completed,retained)=package::with_delivery(source,&pkg,observe,|_|Ok(StageObservation{parts}),|guard|{
            flow::perform_retained(source,input,launchd_directory(fixture),|_|Ok(Vec::new()),guard,co_stages(fixture,stages.clone()),||{
                let ctl=BpCtl::default();checks.borrow_mut().push(ctl.clone());(BpInspection{control:ctl.clone()},CompleteLauncher{inner:BpLauncher{f:fixture,mode:"no-tls",control:ctl}})
            },|_|Ok(()),&manager)
        })?;
        package_budget=Some(retained);Ok(completed)
    }).unwrap();
    package_budget.unwrap().check().unwrap();pkg.close().unwrap();assert_eq!(*manager.calls.borrow(),StartJob::ALL);launchd_reader(fixture).unwrap();finish_check_phases(&checks,3);
}
