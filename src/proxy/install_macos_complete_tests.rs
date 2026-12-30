// Real initial producers, HTTPS, file placement, service UID and startup journals.
// Apple authorization/signatures, launchctl and OS identities remain stand-ins.
#[derive(Default)]
struct CompleteControl{
    returned:Cell<bool>,late_calls:Cell<usize>,entered:Cell<bool>,expire_initial:Cell<bool>,expire_release:Cell<bool>,
    action:RefCell<Option<(std::path::PathBuf,Box<dyn FnOnce()->Result<()>>)>>,
}
type CompleteCtl=std::rc::Rc<CompleteControl>;
struct CompleteHost<'a>{inner:&'a mut BootstrapHost,control:CompleteCtl}
impl account_create::Backend for CompleteHost<'_>{
    fn inspect(&mut self,a:Account)->Result<account_create::Presence>{account_create::Backend::inspect(&mut &mut *self.inner,a)}
    fn create_group(&mut self,a:Account)->Result<()>{account_create::Backend::create_group(&mut &mut *self.inner,a)}
    fn create_user(&mut self,a:Account)->Result<()>{account_create::Backend::create_user(&mut &mut *self.inner,a)}
}
impl bootstrap::Host for CompleteHost<'_>{
    fn check_initial_keychain(&mut self)->Result<()>{bootstrap::Host::check_initial_keychain(&mut &mut *self.inner)}
    fn identity(&mut self)->Result<(String,String)>{
        if self.control.returned.get(){self.control.late_calls.set(self.control.late_calls.get()+1);return Err("fixture callback after publication evidence closed".into());}
        let identity=bootstrap::Host::identity(&mut &mut *self.inner)?;
        let action={let mut action=self.control.action.borrow_mut();if action.as_ref().is_some_and(|(trigger,_)|trigger.exists()){action.take().map(|(_,action)|action)}else{None}};
        if let Some(action)=action{action()?;}
        Ok(identity)
    }
    fn account(&mut self,a:Account)->Result<Account>{bootstrap::Host::account(&mut &mut *self.inner,a)}
}
fn complete_store_locked(f:&Fixture){
    for path in [f.registration().join("state.lock"),f.installation().join("enrollment.lock")]{
        let file=fs::OpenOptions::new().read(true).write(true).open(path).unwrap();
        assert!(fs2::FileExt::try_lock_exclusive(&file).is_err(),"each original lock must remain exclusive independently");
    }
}
struct CompleteLauncher<'a>{inner:BpLauncher<'a>}
impl preflight::bound::Launcher for CompleteLauncher<'_>{
    fn check(&mut self,source:&Source,request:&crate::proxy::service_check::Request,guard:&mut dyn FnMut()->Result<()>)->Result<()>{
        complete_store_locked(self.inner.f);let result=self.inner.check(source,request,guard);complete_store_locked(self.inner.f);result
    }
}
struct CompleteFixture{enrollment:EnrollFixture,wire:serde_json::Value,host:RefCell<BootstrapHost>}
impl CompleteFixture{
    fn new()->Self{
        let seed=co_fixture();let mut initial=BootstrapFixture::new();
        files::prepare_fixture_directories(&initial.host.parent,MACHINE).unwrap();
        let destination=&initial.enrollment.fixture;
        // The package-source stand-in is already present under a genuine
        // directory transaction; these dummy payloads are never executed.
        for name in ["binary-source","review-source","application-source"]{
            fs::rename(seed.installation().join(name),destination.installation().join(name)).unwrap();
        }
        fs::rename(ab_parent(&seed),ab_parent(destination)).unwrap();
        fs::rename(launchd_path(&seed),launchd_path(destination)).unwrap();
        let intent:serde_json::Value=serde_json::from_slice(&fs::read(seed.installation().join("runtime-bootstrap.json")).unwrap()).unwrap();
        initial.wire["runtime_request"]=intent["release_request"].clone();
        bp_oracle_paths(destination);
        let BootstrapFixture{enrollment,wire,host}=initial;Self{enrollment,wire,host:RefCell::new(host)}
    }
    fn source(&self)->Result<Source>{
        let account=self.host.borrow().account.ok_or("fixture account not created")?;
        let f=&self.enrollment.fixture;
        Source::load(RootDirectory::fixture(f.path(),false)?,RootDirectory::fixture(&f.installation(),true)?,
            RootDirectory::fixture(&f.registration(),true)?,account,MACHINE.into())
    }
    fn bytes(&self,input:&[u8])->Vec<u8>{complete_wire(&self.wire,input)}
    fn run(&self,manager:&StartManager<'_>,input:&[u8],tls:bool,stages:CoCtl,checks:FlowChecks,control:CompleteCtl,budget:BootstrapBudget)->Result<()>{
        let f=&self.enrollment.fixture;let bytes=self.bytes(input);let mut host=self.host.borrow_mut();host.active=false;
        let parent=RootDirectory::fixture(&host.parent,false)?;
        let result=complete::perform(parent,&bytes,budget,CompleteHost{inner:&mut host,control:control.clone()},|source,input,observe|{
            control.entered.set(true);complete_store_locked(f);assert!(!source.public.http_fixture());
            assert!(source.initial.is_some());assert_eq!(source.started,budget.started);
            assert_eq!(source.operation().deadline,budget.deadline);
            // Independent OS identity stand-in, not taken from the child's
            // request. The real native worker queries OD/NSS after dropping UID.
            let observed=serde_json::to_vec(&serde_json::json!({"uid":source.account.uid,"gid":source.account.gid,"user":source.account.user_record,"group":source.account.group_record}))?;
            let identity=f.path().join("fixture-account.json");fs::write(&identity,observed)?;fs::set_permissions(identity,fs::Permissions::from_mode(0o644))?;
            assert!(f.source().is_err(),"both initial and Source locks must remain owned");
            let snapshots=[source.key_record.witness(),source.state_record.witness(),source.initial.as_ref().unwrap().intent.witness()];
            let mut completed=flow::perform_retained(source,input,launchd_directory(f),
                |_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{Vec::new()}),observe,co_stages(f,stages),||{
                    assert!(f.source().is_err());let ctl=BpCtl::default();checks.borrow_mut().push(ctl.clone());
                    (BpInspection{control:ctl.clone()},CompleteLauncher{inner:BpLauncher{f,mode:if tls{"tls"}else{"no-tls"},control:ctl}})
                },|_|Ok(()),manager)?;
            assert_eq!([source.key_record.witness(),source.state_record.witness(),source.initial.as_ref().unwrap().intent.witness()],snapshots);
            complete_store_locked(f);source.check()?;
            if control.expire_initial.get(){completed=completed.expired_initial_for_test();}
            if control.expire_release.get(){completed=completed.expired_initial_release_for_test();}
            control.returned.set(true);Ok(completed)
        });
        if result.is_err(){
            let flags=["installation/installation-preparation.intent.json","installation/installation-preparation.complete.json","installation/proxy-installation.json","anchor.json","installation/service-state.intent.json","state",".state.pending",".state.pending/state.key",".state.pending/state.bin",".state.pending/state.lock","installation/service-state.prepared.json","installation/service-state.delegating.json","installation/service-state.complete.json","installation/service-binaries.complete.json","installation/review-bundle.complete.json","installation/application-bundle.complete.json"].map(|name|(name,f.path().join(name).exists()));
            eprintln!("COMPLETE_DIAG entered={} late={} flags={flags:?}",control.entered.get(),control.late_calls.get());
        }
        result
    }
    fn fresh_budget()->BootstrapBudget{BootstrapBudget::capture(Duration::from_secs(30)).unwrap()}
}
fn complete_wire(initial:&serde_json::Value,input:&[u8])->Vec<u8>{
    serde_json::to_vec(&serde_json::json!({"schema":1,"bootstrap_request":serde_json::to_string(initial).unwrap(),"preparation_request":std::str::from_utf8(input).unwrap()})).unwrap()
}

#[test]
fn macos_complete_install_root_clock_is_fixed_bounded_and_not_selectable_by_callers(){
    let complete=BootstrapBudget::complete().unwrap();assert_eq!(complete.limit(),Duration::from_secs(120));
    assert!(BootstrapBudget::capture(Duration::from_secs(46)).is_err());
    assert!(BootstrapBudget::capture(Duration::from_secs(120)).is_err());
    let setup=BootstrapBudget::first_setup().unwrap();
    assert_eq!(setup.limit(),Duration::from_secs(300));
    for seconds in [121,299,300,301] {
        assert!(BootstrapBudget::capture(Duration::from_secs(seconds)).is_err());
        let synthetic=BootstrapBudget{started:setup.started,deadline:setup.started+Duration::from_secs(seconds)};
        assert_eq!(synthetic.check().is_ok(),seconds==300);
    }
    assert!(complete_spent(121).check().is_ok());
    assert!(complete_spent(300).check().is_err());
    assert!(BootstrapBudget::capture(Duration::ZERO).is_err());
    let now=Instant::now();let legacy:BootstrapBudget=(now-Duration::from_secs(31)).into();assert!(legacy.check().is_err());
    let future:BootstrapBudget=(now+Duration::from_secs(1)).into();assert!(future.check().is_err());
    assert!(BootstrapBudget{started:now,deadline:now+Duration::from_secs(121)}.check().is_err());
    assert!(BootstrapBudget{started:now,deadline:now}.check().is_err());
}

fn complete_spent(seconds:u64)->BootstrapBudget{
    let limit=BootstrapBudget::first_setup().unwrap().limit();let started=Instant::now()-Duration::from_secs(seconds);
    BootstrapBudget{started,deadline:started+limit}
}

#[test]#[ignore="isolated Root full installer after the standalone command ceiling"]
fn macos_complete_install_root_retains_full_origin_beyond_thirty_seconds_through_tls_and_startup(){
    for tls in [false,true]{
        let f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);
        let budget=complete_spent(121);let checks=FlowChecks::default();let ctl=CompleteCtl::default();
        f.run(&manager,&preparation_input(tls),tls,CoCtl::default(),checks.clone(),ctl.clone(),budget).unwrap();
        assert_eq!(f.enrollment.requests().len(),3);assert_eq!(*manager.calls.borrow(),StartJob::ALL);
        finish_check_phases(&checks,3);assert!(ctl.returned.get());assert_eq!(ctl.late_calls.get(),0);
        assert!(budget.remaining().unwrap()<Duration::from_secs(179));
        assert_eq!(budget.deadline,budget.started+Duration::from_secs(300));
    }
}

#[test]#[ignore="isolated Root expired complete installation before all effects"]
fn macos_complete_install_root_expired_full_origin_never_creates_or_contacts(){
    let f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let stages=CoCtl::default();
    assert!(f.run(&manager,&preparation_input(false),false,stages.clone(),FlowChecks::default(),CompleteCtl::default(),complete_spent(301)).is_err());
    assert!(f.host.borrow().calls.is_empty());assert!(f.enrollment.requests().is_empty());
    assert!(stages.steps.borrow().is_empty()&&manager.calls.borrow().is_empty());
    assert!(!preparation_intent(&f.enrollment.fixture).exists());
}

#[test]#[ignore="isolated Root complete installer with real service UID"]
fn macos_complete_install_root_runs_initial_https_through_real_preparation_publication_and_startup(){
    let f=CompleteFixture::new();let fixture=&f.enrollment.fixture;let manager=StartManager::new(fixture);
    let stages=CoCtl::default();let checks=FlowChecks::default();let ctl=CompleteCtl::default();
    f.run(&manager,&preparation_input(false),false,stages.clone(),checks.clone(),ctl.clone(),CompleteFixture::fresh_budget()).unwrap();
    assert_eq!(f.host.borrow().calls,["group","user"]);assert!(f.host.borrow().locks>20);
    assert_eq!(f.enrollment.requests().iter().map(|r|r.path.as_str()).collect::<Vec<_>>(),["/v2/install","/v4/policy","/v3/detection-catalog"]);
    assert_eq!(*stages.steps.borrow(),[components::Step::Binaries,components::Step::Review,components::Step::Application,components::Step::Layout,components::Step::Jobs]);
    assert_eq!(stages.closes.get(),1);finish_check_phases(&checks,3);assert_eq!(*manager.calls.borrow(),StartJob::ALL);
    assert!(ctl.returned.get());assert_eq!(ctl.late_calls.get(),0);launchd_reader(fixture).unwrap();let _=finish_snapshot(fixture);
    f.source().unwrap().finish().unwrap();
}

#[test]#[ignore="isolated Root complete TLS installation"]
fn macos_complete_install_root_retains_enrollment_inputs_through_tls_and_uid_child(){
    let f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let checks=FlowChecks::default();
    f.run(&manager,&preparation_input(true),true,CoCtl::default(),checks.clone(),CompleteCtl::default(),CompleteFixture::fresh_budget()).unwrap();
    finish_check_phases(&checks,3);assert_eq!(*manager.calls.borrow(),StartJob::ALL);assert!(f.enrollment.fixture.path().join("proxy-tls/generation.json").is_file());
    let _=finish_snapshot(&f.enrollment.fixture);assert_eq!(f.enrollment.requests().len(),3);
}

#[test]#[ignore="isolated Root complete installer continuation"]
fn macos_complete_install_root_retry_after_lost_ack_preserves_store_and_skips_all_network(){
    let mut f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let input=preparation_input(false);
    let stages=CoCtl::default();stages.close_error.set(true);
    assert!(f.run(&manager,&input,false,stages,FlowChecks::default(),CompleteCtl::default(),CompleteFixture::fresh_budget()).is_err());
    let original=fs::read(f.enrollment.fixture.registration().join("state.bin")).unwrap();let snapshot=finish_snapshot(&f.enrollment.fixture);
    f.enrollment.server.finish();let retry=CoCtl::default();let checks=FlowChecks::default();
    f.run(&manager,&input,false,retry.clone(),checks.clone(),CompleteCtl::default(),CompleteFixture::fresh_budget()).unwrap();
    assert!(retry.steps.borrow().is_empty());finish_check_phases(&checks,1);assert_eq!(f.enrollment.requests().len(),3);
    assert_eq!(fs::read(f.enrollment.fixture.registration().join("state.bin")).unwrap(),original);preparation_retry_unchanged(&snapshot);
    assert_eq!(f.host.borrow().calls,["group","user"]);assert_eq!(*manager.calls.borrow(),StartJob::ALL);
}

#[test]#[ignore="isolated Root complete installer publication recovery"]
fn macos_complete_install_root_resumes_partial_publication_without_reenrollment(){
    let mut f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let input=preparation_input(false);
    files::inject(files::Fault::LaunchdFirst);assert!(f.run(&manager,&input,false,CoCtl::default(),FlowChecks::default(),CompleteCtl::default(),CompleteFixture::fresh_budget()).is_err());assert!(files::fault_consumed());
    let snapshot=preparation_retry_snapshot(&f.enrollment.fixture);let state=fs::read(f.enrollment.fixture.registration().join("state.bin")).unwrap();
    f.enrollment.server.finish();let stages=CoCtl::default();let checks=FlowChecks::default();
    f.run(&manager,&input,false,stages.clone(),checks.clone(),CompleteCtl::default(),CompleteFixture::fresh_budget()).unwrap();
    assert!(stages.steps.borrow().is_empty());finish_check_phases(&checks,2);preparation_retry_unchanged(&snapshot);
    assert_eq!(fs::read(f.enrollment.fixture.registration().join("state.bin")).unwrap(),state);assert_eq!(f.enrollment.requests().len(),3);
}

#[test]#[ignore="isolated Root enrollment proof transfer"]
fn macos_complete_install_root_rejects_replaced_enrollment_originals_before_finish(){
    for relative in ["installation/root-enrollment.intent.json","installation/registration/state.key","installation/registration/state.bin"]{
        let f=CompleteFixture::new();let path=f.enrollment.fixture.path().join(relative);
        bootstrap_action(bootstrap::Stage::Enrollment,move||bootstrap_recreate(path));
        let manager=StartManager::new(&f.enrollment.fixture);let stages=CoCtl::default();
        assert!(f.run(&manager,&preparation_input(false),false,stages.clone(),FlowChecks::default(),CompleteCtl::default(),CompleteFixture::fresh_budget()).is_err());
        bootstrap::AFTER_PHASE.with(|v|assert!(v.borrow().is_none(),"enrollment transition not reached"));
        assert!(stages.steps.borrow().is_empty()&&manager.calls.borrow().is_empty());assert!(!preparation_intent(&f.enrollment.fixture).exists());
        assert_eq!(f.enrollment.requests().len(),3);
    }
}

#[test]#[ignore="isolated Root retained Source enrollment proofs"]
fn macos_complete_install_root_rechecks_original_store_and_intent_during_finalization(){
    for relative in ["installation/root-enrollment.intent.json","installation/registration/state.key","installation/registration/state.bin"]{
        let f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let ctl=CompleteCtl::default();let path=f.enrollment.fixture.path().join(relative);
        *ctl.action.borrow_mut()=Some((preparation_complete(&f.enrollment.fixture),Box::new(move||bootstrap_recreate(path))));
        assert!(f.run(&manager,&preparation_input(false),false,CoCtl::default(),FlowChecks::default(),ctl.clone(),CompleteFixture::fresh_budget()).is_err());
        assert!(ctl.action.borrow().is_none(),"post-preparation callback not reached");assert!(manager.calls.borrow().is_empty());assert_eq!(f.enrollment.requests().len(),3);
    }
}

#[test]#[ignore="isolated Root complete installer original deadline"]
fn macos_complete_install_root_expiry_at_enrollment_transition_never_rearms_for_finish(){
    let f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let budget=BootstrapBudget::capture(Duration::from_secs(1)).unwrap();
    bootstrap_action(bootstrap::Stage::Enrollment,move||{bootstrap_expire(budget);Ok(())});
    let stages=CoCtl::default();assert!(f.run(&manager,&preparation_input(false),false,stages.clone(),FlowChecks::default(),CompleteCtl::default(),budget).is_err());
    bootstrap::AFTER_PHASE.with(|v|assert!(v.borrow().is_none(),"enrollment transition not reached"));assert!(stages.steps.borrow().is_empty());
    assert!(!preparation_intent(&f.enrollment.fixture).exists());
}

#[test]#[ignore="isolated Root complete installer final receipt admission"]
fn macos_complete_install_root_corrupt_final_never_falls_back_to_producers_or_network(){
    let mut f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let input=preparation_input(false);
    f.run(&manager,&input,false,CoCtl::default(),FlowChecks::default(),CompleteCtl::default(),CompleteFixture::fresh_budget()).unwrap();
    let state=fs::read(f.enrollment.fixture.registration().join("state.bin")).unwrap();let receipt=launchd_receipt(&f.enrollment.fixture);fs::write(&receipt,b"corrupt-final-preserve").unwrap();
    f.enrollment.server.finish();let stages=CoCtl::default();
    assert!(f.run(&manager,&input,false,stages.clone(),FlowChecks::default(),CompleteCtl::default(),CompleteFixture::fresh_budget()).is_err());
    assert!(stages.steps.borrow().is_empty());assert_eq!(*manager.calls.borrow(),StartJob::ALL);assert_eq!(f.enrollment.requests().len(),3);
    assert_eq!(fs::read(receipt).unwrap(),b"corrupt-final-preserve");assert_eq!(fs::read(f.enrollment.fixture.registration().join("state.bin")).unwrap(),state);
}

#[test]#[ignore="isolated Root complete keychain refusal"]
fn macos_complete_install_root_private_keychain_error_is_redacted_before_effects(){
    let mut f=BootstrapFixture::new();
    f.host.locked=true;
    let bytes=complete_wire(&f.wire,&preparation_input(true));
    let error=complete::perform(RootDirectory::fixture(&f.host.parent,false).unwrap(),&bytes,
        CompleteFixture::fresh_budget(),&mut f.host,|_,_,_|panic!("reached finish")).unwrap_err();
    assert_eq!(error.to_string(),"initial device keychain check unavailable");
    assert!(f.host.calls.is_empty()&&f.host.account.is_none());
    f.no_network();
}

#[test]#[ignore="isolated Root complete malformed input before effects"]
fn macos_complete_install_root_bad_ca_and_outer_images_create_no_transaction_or_account(){
    let mut f=BootstrapFixture::new();let valid=preparation_input(true);assert!(preparation::validate_request(&valid).is_ok());
    let good:serde_json::Value=serde_json::from_slice(&valid).unwrap();
    let roots=good["roots"].as_array().unwrap();assert!(!roots.is_empty());
    for bad in [serde_json::json!(["%%%"]),serde_json::json!([STANDARD.encode(b"not-a-certificate")]),serde_json::json!([roots[0].clone(),roots[0].clone()]),serde_json::json!([{"image":"synthetic"}])]{
        let mut input=good.clone();input["roots"]=bad;let bytes=complete_wire(&f.wire,&serde_json::to_vec(&input).unwrap());
        assert!(complete::perform(RootDirectory::fixture(&f.host.parent,false).unwrap(),&bytes,CompleteFixture::fresh_budget(),&mut f.host,|_,_,_|panic!("malformed CA reached finish")).is_err());
        assert_eq!(fs::read_dir(&f.host.parent).unwrap().count(),0);assert!(f.host.calls.is_empty());f.no_network();
    }
    let bytes=complete_wire(&f.wire,&preparation_input(false));let wire:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
    for field in ["bootstrap_request","preparation_request"]{
        let mut bad=wire.clone();bad[field]=serde_json::json!({"image":"synthetic"});
        assert!(complete::perform(RootDirectory::fixture(&f.host.parent,false).unwrap(),&serde_json::to_vec(&bad).unwrap(),CompleteFixture::fresh_budget(),&mut f.host,|_,_,_|panic!("outer image reached finish")).is_err());
    }
    assert_eq!(fs::read_dir(&f.host.parent).unwrap().count(),0);f.no_network();
}

#[test]#[ignore="isolated Root final inherited admission cap"]
fn macos_complete_install_root_expired_enrollment_cap_after_finish_prevents_final_ack(){
    let f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let control=CompleteCtl::default();control.expire_initial.set(true);
    assert!(f.run(&manager,&preparation_input(false),false,CoCtl::default(),FlowChecks::default(),control.clone(),CompleteFixture::fresh_budget()).is_err());
    assert!(control.returned.get());assert_eq!(control.late_calls.get(),0);assert_eq!(*manager.calls.borrow(),StartJob::ALL);
    launchd_reader(&f.enrollment.fixture).unwrap();let _=finish_snapshot(&f.enrollment.fixture);
    f.source().unwrap().finish().unwrap();
}

#[test]#[ignore="isolated Root original runtime release admission after holder closes"]
fn macos_complete_install_root_expired_release_cap_after_finish_prevents_final_ack(){
    let f=CompleteFixture::new();let manager=StartManager::new(&f.enrollment.fixture);let control=CompleteCtl::default();control.expire_release.set(true);
    assert!(f.run(&manager,&preparation_input(false),false,CoCtl::default(),FlowChecks::default(),control.clone(),BootstrapBudget::complete().unwrap()).is_err());
    assert!(control.returned.get());assert_eq!(control.late_calls.get(),0);assert_eq!(*manager.calls.borrow(),StartJob::ALL);
    launchd_reader(&f.enrollment.fixture).unwrap();let _=finish_snapshot(&f.enrollment.fixture);
    f.source().unwrap().finish().unwrap();
}
