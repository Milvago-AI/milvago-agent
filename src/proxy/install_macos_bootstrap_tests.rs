// Included alongside the real bounded enrollment loopback server.
struct BootstrapHost{account:Option<Account>,present:account_create::Presence,calls:Vec<&'static str>,parent:std::path::PathBuf,locks:usize,ca:String,active:bool,fail_key:bool,key_reached:bool,complete:usize,tamper_at:Option<usize>,locked:bool}
impl account_create::Backend for &mut BootstrapHost{
    fn inspect(&mut self,a:Account)->Result<account_create::Presence>{
        if self.account.is_some_and(|value|value!=a){return Err("fixture account changed".into());}Ok(self.present)
    }
    fn create_group(&mut self,a:Account)->Result<()>{
        assert_eq!(self.present,account_create::Presence::Empty);self.account=Some(a);self.present=account_create::Presence::Group;self.calls.push("group");Ok(())
    }
    fn create_user(&mut self,a:Account)->Result<()>{
        assert!(self.account==Some(a));assert_eq!(self.present,account_create::Presence::Group);self.present=account_create::Presence::Complete;self.calls.push("user");Ok(())
    }
}
impl bootstrap::Host for &mut BootstrapHost{
    fn check_initial_keychain(&mut self)->Result<()>{
        if self.locked{return Err("fixture keychain locked".into());}
        Ok(())
    }
    fn identity(&mut self)->Result<(String,String)>{
        let root=self.parent.join("Milvago").join(crate::extension_update::EDITION);
        // Fixture trust is provisioned only after the retained fresh layout and
        // enrollment lock exist. Production uses its administrator-owned config.
        if root.join("installation/enrollment.lock").exists()&&!root.join("config").exists(){
            let certs=root.join("config/certs");fs::create_dir_all(&certs)?;
            for path in [root.join("config"),certs.clone()]{fs::set_permissions(path,fs::Permissions::from_mode(0o755))?;}
            fs::write(certs.join("ca.pem"),&self.ca)?;fs::set_permissions(certs.join("ca.pem"),fs::Permissions::from_mode(0o644))?;
            let config=root.join("config/milvago.toml");fs::write(&config,"[tls]\nallow_private_ca=true\nca_file=\"certs/ca.pem\"\n")?;
            fs::set_permissions(config,fs::Permissions::from_mode(0o644))?;
        }
        let mut contended=0;
        for path in [self.parent.join(".milvago-directories.lock"),root.join("installation/enrollment.lock")]{
            if path.exists(){
                let file=fs::OpenOptions::new().read(true).write(true).open(path)?;
                let locked=fs2::FileExt::try_lock_exclusive(&file).is_err();
                if self.active{assert!(locked,"original coordinator lock was released");}
                if locked{contended+=1;self.locks+=1;}
            }
        }
        if contended==2{self.active=true;}
        let registration=root.join("installation/registration");
        if self.fail_key&&registration.join("state.key").exists()&&!root.join("installation/root-enrollment.intent.json").exists(){
            self.fail_key=false;self.key_reached=true;return Err("fixture key created before intent".into());
        }
        if registration.join("state.bin").exists(){
            // The fixture observes encrypted state without taking the transient
            // Store lock that the producer may legitimately hold in a callback.
            let key=fs::read(registration.join("state.key"))?;let raw=fs::read(registration.join("state.bin"))?;
            if raw.len()>29{
                let cipher=Aes256Gcm::new_from_slice(&key).unwrap();
                let plain=cipher.decrypt((&raw[1..13]).try_into().unwrap(),Payload{msg:&raw[13..],aad:crate::AAD}).unwrap();
                let state:State=serde_json::from_slice(&plain).unwrap();
                if state.shadow_policy.is_some()&&state.detection.envelope.is_some(){
                    self.complete+=1;
                    if self.tamper_at==Some(self.complete){
                        self.tamper_at=None;let mut raw=raw;raw.push(0);fs::write(registration.join("state.bin"),raw)?;
                    }
                }
            }
        }
        Ok((MACHINE.into(),"synthetic".into()))
    }
    fn account(&mut self,a:Account)->Result<Account>{
        if self.account!=Some(a)||self.present!=account_create::Presence::Complete{return Err("fixture account absent".into());}Ok(a)
    }
}
struct BootstrapFixture{enrollment:EnrollFixture,wire:serde_json::Value,host:BootstrapHost}
impl BootstrapFixture{
    fn new()->Self{
        let seed=fixture();let root=tempfile::tempdir_in(std::env::var_os("TMPDIR").unwrap()).unwrap();
        fs::set_permissions(root.path(),fs::Permissions::from_mode(0o755)).unwrap();
        files::prepare_fixture_directories(root.path(),MACHINE).unwrap();
        let path=root.path().join("Milvago").join(crate::extension_update::EDITION);
        for relative in ["runtime.json","installation/runtime-bootstrap.json","installation/provision.json","installation/registration/state.key","installation/registration/state.lock","installation/registration/state.bin"]{
            fs::copy(seed.path().join(relative),path.join(relative)).unwrap();
        }
        let tls=enroll_tls_materials();let enrollment=EnrollFixture::with_fixture(Some(tls.valid),Fixture{root,prepared:Some(path)});
        let old:serde_json::Value=serde_json::from_slice(&fs::read(enrollment.fixture.installation().join("runtime-bootstrap.json")).unwrap()).unwrap();
        let wire=serde_json::json!({"schema":1,"account_request":"{\"schema\":1,\"uid\":1000,\"gid\":1001}",
            "runtime_request":old["release_request"],"provision_request":String::from_utf8(fs::read(enrollment.fixture.installation().join("provision.json")).unwrap()).unwrap()});
        let parent=enrollment.fixture.root.path().to_owned();
        fs::remove_dir_all(parent.join("Milvago")).unwrap();
        for name in [".milvago-directories.intent.json",".milvago-directories.prepared.json",".milvago-directories.complete.json",".milvago-directories.lock"]{fs::remove_file(parent.join(name)).unwrap();}
        Self{enrollment,wire,host:BootstrapHost{account:None,present:account_create::Presence::Empty,calls:Vec::new(),parent,locks:0,ca:tls.ca_pem,active:false,fail_key:false,key_reached:false,complete:0,tamper_at:None,locked:false}}
    }
    fn run_at(&mut self,budget:BootstrapBudget)->Result<()>{
        let request=bootstrap::Request::parse(&serde_json::to_vec(&self.wire)?)?;
        self.host.active=false;
        bootstrap::perform(RootDirectory::fixture(&self.host.parent,false)?,&request,budget,&mut self.host)
    }
    fn run(&mut self)->Result<()>{self.run_at(BootstrapBudget::capture(Duration::from_secs(30))?)}
    fn snapshot(&self,relative:&str)->(u64,Vec<u8>){let path=self.enrollment.fixture.path().join(relative);(fs::metadata(&path).unwrap().ino(),fs::read(path).unwrap())}
    fn no_network(&self){assert!(self.enrollment.requests().is_empty());}
}
fn bootstrap_action(stage:bootstrap::Stage,action:impl FnOnce()->Result<()>+'static){
    bootstrap::AFTER_PHASE.with(|value|{assert!(value.borrow().is_none());*value.borrow_mut()=Some((stage,Box::new(action)));});
}
fn bootstrap_recreate(path:std::path::PathBuf)->Result<()>{
    let original=path.with_extension("original");fs::rename(&path,&original)?;fs::copy(original,&path)?;Ok(())
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_locked_keychain_stops_before_account_and_allows_retry(){
    let mut f=BootstrapFixture::new();
    f.host.locked=true;
    for _ in 0..2{
        assert!(f.run().is_err());
        assert!(f.host.calls.is_empty()&&f.host.account.is_none());
        f.no_network();
        let root=f.enrollment.fixture.path();
        for path in ["installation/service-account.intent.json","installation/service-account.complete.json",
            "runtime.json","installation/runtime-bootstrap.json","installation/provision.json",
            "installation/registration/state.key","installation/root-enrollment.intent.json"]{
            assert!(!root.join(path).try_exists().unwrap(),"{path}");
        }
    }
    f.host.locked=false;
    f.run().unwrap();
    assert_eq!(f.host.calls,["group","user"]);
    assert_eq!(f.enrollment.requests().iter().filter(|r|r.path=="/v2/install").count(),1);
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_fresh_chain_enrolls_under_both_original_locks(){
    let mut f=BootstrapFixture::new();f.run().unwrap();assert_eq!(f.host.calls,["group","user"]);assert!(f.host.locks>20);
    assert_eq!(f.enrollment.requests().iter().map(|r|r.path.as_str()).collect::<Vec<_>>(),["/v2/install","/v4/policy","/v3/detection-catalog"]);
    let state=f.enrollment.state();assert_eq!(state.device_id,f.enrollment.device);assert!(!state.credential.is_empty());
    assert_eq!(state.machine.unwrap().fingerprint,MACHINE);assert!(!f.enrollment.fixture.public().exists());
    let private=RootDirectory::fixture(&f.enrollment.fixture.installation(),true).unwrap();
    let lock=private.enrollment_lock().unwrap();files::close(lock).unwrap();private.close().unwrap();
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_identical_retry_preserves_created_identity_and_inputs(){
    let mut f=BootstrapFixture::new();f.run().unwrap();
    let names=["installation/service-account.intent.json","installation/service-account.complete.json","runtime.json","installation/runtime-bootstrap.json","installation/provision.json","installation/registration/state.key","installation/root-enrollment.intent.json"];
    let originals=names.map(|name|f.snapshot(name));let account=f.host.account;
    f.run().unwrap();assert!(f.host.account==account);assert_eq!(f.host.calls,["group","user"]);
    for(name,original)in names.into_iter().zip(originals){assert_eq!(f.snapshot(name),original);}
    assert_eq!(f.enrollment.requests().iter().filter(|r|r.path=="/v2/install").count(),1);
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_resumes_written_runtime_intent_and_stage_without_recreating_account(){
    for point in [files::Fault::RuntimeIntentWrite,files::Fault::RuntimeStaged,files::Fault::RuntimeAfterRename]{
        let mut f=BootstrapFixture::new();files::inject(point);assert!(f.run().is_err());assert!(files::fault_consumed());f.no_network();
        let creator=f.snapshot("installation/service-account.intent.json");let runtime=f.snapshot("installation/runtime-bootstrap.json");let account=f.host.account;
        f.run().unwrap();assert!(f.host.account==account);assert_eq!(f.host.calls,["group","user"]);
        assert_eq!(f.snapshot("installation/service-account.intent.json"),creator);assert_eq!(f.snapshot("installation/runtime-bootstrap.json"),runtime);
    }
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_resumes_provision_stage_and_published_bytes_without_reset(){
    for point in [files::Fault::ProvisionStaged,files::Fault::ProvisionAfterRename]{
        let mut f=BootstrapFixture::new();files::inject(point);assert!(f.run().is_err());assert!(files::fault_consumed());f.no_network();
        let creator=f.snapshot("installation/service-account.intent.json");let runtime=f.snapshot("runtime.json");
        f.run().unwrap();assert_eq!(f.host.calls,["group","user"]);assert_eq!(f.snapshot("installation/service-account.intent.json"),creator);assert_eq!(f.snapshot("runtime.json"),runtime);
    }
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_resumes_pending_and_accepted_enrollment_without_second_post(){
    for point in [files::Fault::EnrollPending,files::Fault::EnrollReply]{
        let mut f=BootstrapFixture::new();files::inject(point);assert!(f.run().is_err());assert!(files::fault_consumed());
        let key=f.snapshot("installation/registration/state.key");let intent=f.snapshot("installation/root-enrollment.intent.json");
        f.run().unwrap();assert_eq!(f.snapshot("installation/registration/state.key"),key);assert_eq!(f.snapshot("installation/root-enrollment.intent.json"),intent);
        assert_eq!(f.enrollment.requests().iter().filter(|r|r.path=="/v2/install").count(),1);assert_eq!(f.host.calls,["group","user"]);
    }
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_original_creator_replacement_between_phases_stops_runtime(){
    for name in ["service-account.intent.json","service-account.complete.json"]{
        let mut f=BootstrapFixture::new();let path=f.enrollment.fixture.installation().join(name);
        bootstrap_action(bootstrap::Stage::Account,move||bootstrap_recreate(path));
        assert!(f.run().is_err());bootstrap::AFTER_PHASE.with(|v|assert!(v.borrow().is_none(),"account boundary not reached"));f.no_network();assert!(!f.enrollment.fixture.path().join("runtime.json").exists());
    }
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_original_runtime_replacement_between_phases_stops_import(){
    for relative in ["runtime.json","installation/runtime-bootstrap.json"]{
        let mut f=BootstrapFixture::new();let path=f.enrollment.fixture.path().join(relative);
        bootstrap_action(bootstrap::Stage::Runtime,move||bootstrap_recreate(path));
        assert!(f.run().is_err());bootstrap::AFTER_PHASE.with(|v|assert!(v.borrow().is_none(),"runtime boundary not reached"));f.no_network();assert!(!f.enrollment.fixture.installation().join("provision.json").exists());
    }
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_original_provision_replacement_between_phases_stops_enrollment(){
    let mut f=BootstrapFixture::new();let path=f.enrollment.fixture.installation().join("provision.json");
    bootstrap_action(bootstrap::Stage::Provision,move||bootstrap_recreate(path));
    assert!(f.run().is_err());bootstrap::AFTER_PHASE.with(|v|assert!(v.borrow().is_none(),"provision boundary not reached"));f.no_network();assert!(!f.enrollment.intent().exists());
    assert_eq!(fs::read_dir(f.enrollment.fixture.registration()).unwrap().count(),0);
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_changed_request_never_recreates_or_overwrites_completed_inputs(){
    let mut f=BootstrapFixture::new();f.run().unwrap();let before=f.snapshot("installation/service-account.intent.json");
    f.wire["account_request"]=serde_json::json!("{\"schema\":1,\"uid\":1002,\"gid\":1001}");
    assert!(f.run().is_err());assert_eq!(f.snapshot("installation/service-account.intent.json"),before);assert_eq!(f.host.calls,["group","user"]);
    assert_eq!(f.enrollment.requests().len(),3);
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_expired_caller_budget_creates_no_lock_directory_or_account(){
    let mut f=BootstrapFixture::new();let budget=BootstrapBudget::capture(Duration::from_millis(10)).unwrap();bootstrap_expire(budget);
    assert!(f.run_at(budget).is_err());assert_eq!(fs::read_dir(&f.host.parent).unwrap().count(),0);assert!(f.host.calls.is_empty());f.no_network();
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_budget_expiry_between_phases_never_rearms_for_import(){
    let mut f=BootstrapFixture::new();let budget=BootstrapBudget::capture(Duration::from_millis(250)).unwrap();
    bootstrap_action(bootstrap::Stage::Runtime,move||{bootstrap_expire(budget);Ok(())});
    assert!(f.run_at(budget).is_err());bootstrap::AFTER_PHASE.with(|value|assert!(value.borrow().is_none(),"runtime phase was not reached"));
    f.no_network();assert!(!f.enrollment.fixture.installation().join("provision.json").exists());
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_wire_rejects_images_duplicate_fields_and_malformed_inner_documents(){
    let f=BootstrapFixture::new();assert!(bootstrap::Request::parse(&serde_json::to_vec(&f.wire).unwrap()).is_ok());
    for field in ["schema","account_request","runtime_request","provision_request"]{
        for bad in [serde_json::Value::Null,serde_json::json!({"image":"synthetic"}),serde_json::json!([])]{
            let mut wire=f.wire.clone();wire[field]=bad;assert!(bootstrap::Request::parse(&serde_json::to_vec(&wire).unwrap()).is_err());
        }
    }
    for field in ["account_request","runtime_request","provision_request"]{
        let mut wire=f.wire.clone();wire[field]=serde_json::json!("{}");assert!(bootstrap::Request::parse(&serde_json::to_vec(&wire).unwrap()).is_err());
        let original=serde_json::to_string(&f.wire).unwrap();let duplicate=format!("{{\"{field}\":\"synthetic\",{}",&original[1..]);
        assert!(bootstrap::Request::parse(duplicate.as_bytes()).is_err());
    }
    let mut wire=f.wire.clone();wire["unexpected"]=serde_json::json!(true);assert!(bootstrap::Request::parse(&serde_json::to_vec(&wire).unwrap()).is_err());
    assert!(bootstrap::Request::parse(&vec![b' ';65537]).is_err());
    assert_eq!(fs::read_dir(&f.host.parent).unwrap().count(),0);
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_key_before_intent_retry_preserves_all_original_leaves(){
    let mut f=BootstrapFixture::new();f.host.fail_key=true;assert!(f.run().is_err());assert!(f.host.key_reached);f.no_network();
    assert!(!f.enrollment.intent().exists());assert!(!f.enrollment.fixture.registration().join("state.bin").exists());
    let names=["installation/registration/state.key","installation/registration/state.lock","installation/service-account.intent.json","installation/service-account.complete.json","runtime.json","installation/runtime-bootstrap.json","installation/provision.json"];
    let originals=names.map(|name|f.snapshot(name));assert_eq!(originals[0].1.len(),32);assert_eq!(originals[1].1.len(),0);
    f.run().unwrap();assert_eq!(f.host.calls,["group","user"]);
    for(name,original)in names.into_iter().zip(originals){assert_eq!(f.snapshot(name),original);}
    assert_eq!(f.enrollment.requests().iter().map(|r|r.path.as_str()).collect::<Vec<_>>(),["/v2/install","/v4/policy","/v3/detection-catalog"]);
}

#[test]#[ignore="isolated Root initial bootstrap"]
fn macos_bootstrap_root_final_observer_cannot_change_the_completed_store_before_ack(){
    let mut control=BootstrapFixture::new();control.run().unwrap();let final_observation=control.host.complete;assert!(final_observation>0);
    let mut f=BootstrapFixture::new();f.host.tamper_at=Some(final_observation);
    assert!(f.run().is_err());assert!(f.host.tamper_at.is_none(),"last enrollment observer was not reached");
    assert_eq!(f.host.complete,final_observation);assert_eq!(f.enrollment.requests().len(),3);
    assert!(crate::Store::read_existing(&f.enrollment.fixture.registration()).unwrap().load().is_err());
}

#[test]#[ignore="isolated Root short inherited account budget"]
fn macos_bootstrap_root_account_phase_keeps_short_budget_without_outer_guard(){
    let mut f=BootstrapFixture::new();files::prepare_fixture_directories(&f.host.parent,MACHINE).unwrap();
    let budget=BootstrapBudget::capture(Duration::from_millis(250)).unwrap();
    let private=RootDirectory::fixture(&f.enrollment.fixture.installation(),true).unwrap();
    let lock=files::EnrollmentLock::acquire(&private,&||budget.check()).unwrap();
    let context=account_create::Context::load_held(RootDirectory::fixture(f.enrollment.fixture.path(),false).unwrap(),private,MACHINE.into(),budget,Some(&lock)).unwrap();
    bootstrap_expire(budget);
    let request=account_create::Request::parse(br#"{"schema":1,"uid":1000,"gid":1001}"#).unwrap();
    assert!(account_create::perform_retained(context,&request,&mut f.host,||Ok(MACHINE.into())).is_err());
    assert!(f.host.calls.is_empty());assert!(!f.enrollment.fixture.installation().join("service-account.intent.json").exists());lock.close().unwrap();
}

#[test]#[ignore="isolated Root short inherited runtime budget"]
fn macos_bootstrap_root_runtime_phase_keeps_short_budget_without_outer_guard(){
    let mut f=BootstrapFixture::new();bootstrap_action(bootstrap::Stage::Account,||Err("fixture stop after creator".into()));assert!(f.run().is_err());
    bootstrap::AFTER_PHASE.with(|v|assert!(v.borrow().is_none()));
    let account=f.host.account.unwrap();let runtime=f.wire["runtime_request"].as_str().unwrap();
    let budget=BootstrapBudget::capture(Duration::from_millis(250)).unwrap();
    let private=RootDirectory::fixture(&f.enrollment.fixture.installation(),true).unwrap();
    let lock=files::EnrollmentLock::acquire(&private,&||budget.check()).unwrap();
    let context=runtime::Context::load_held(RootDirectory::fixture(f.enrollment.fixture.path(),false).unwrap(),private,
        RootDirectory::fixture(&f.enrollment.fixture.registration(),true).unwrap(),runtime.as_bytes(),account,MACHINE.into(),budget,Some(&lock)).unwrap();
    bootstrap_expire(budget);assert!(runtime::perform_retained(context,||Ok((account,MACHINE.into()))).is_err());
    assert!(!f.enrollment.fixture.path().join("runtime.json").exists());assert!(!f.enrollment.fixture.installation().join("runtime-bootstrap.json").exists());lock.close().unwrap();f.no_network();
}

#[test]#[ignore="isolated Root short inherited directory budget"]
fn macos_bootstrap_root_foundation_keeps_short_budget_after_native_observation(){
    let f=BootstrapFixture::new();let budget=BootstrapBudget::capture(Duration::from_millis(50)).unwrap();
    let result=files::directories::Foundation::prepare(RootDirectory::fixture(&f.host.parent,false).unwrap(),MACHINE.into(),budget,||{bootstrap_expire(budget);Ok(MACHINE.into())});
    assert!(result.is_err());assert!(!f.host.parent.join(".milvago-directories.intent.json").exists());assert!(!f.host.parent.join("Milvago").exists());f.no_network();
}
