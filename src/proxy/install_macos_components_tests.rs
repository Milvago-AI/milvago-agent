// The real six producers execute; dummy bytes never run. Only Apple signature,
// APFS-anchor and immutable-flag observations use the existing Linux stand-ins.
#[derive(Default)]struct CoControl{steps:std::cell::RefCell<Vec<components::Step>>,fail:std::cell::Cell<Option<components::Step>>,skip_action:std::cell::Cell<bool>,verify_error:std::cell::Cell<bool>,close_error:std::cell::Cell<bool>,closes:std::cell::Cell<usize>,verified_closed:std::cell::Cell<bool>}
type CoCtl=std::rc::Rc<CoControl>;
struct CoStages<'a>{f:&'a Fixture,control:CoCtl,global:RootDirectory,apps:files::application_bundle::Applications}
fn co_fixture()->Fixture{let f=ab_fixture();fs::create_dir(launchd_path(&f)).unwrap();fs::set_permissions(launchd_path(&f),fs::Permissions::from_mode(0o755)).unwrap();f}
fn co_intent(f:&Fixture)->std::path::PathBuf{f.installation().join("component-install.intent.json")}
fn co_complete(f:&Fixture)->std::path::PathBuf{f.installation().join("component-install.complete.json")}
fn co_stages(f:&Fixture,control:CoCtl)->CoStages<'_>{CoStages{f,control,global:launchd_directory(f),apps:ab_apps(f)}}
fn co_prepare(f:&Fixture,c:CoCtl)->Result<()>{components::perform(f.source()?,||Ok((ACCOUNT,MACHINE.into())),co_stages(f,c))}
impl components::Stages for CoStages<'_>{
    fn preflight(&mut self,s:&Source)->Result<()>{components::destinations(s,&self.global,&self.apps)}
    fn require_undiscovered(&self,s:&Source)->Result<()>{components::require_undiscovered(s,&self.global)}
    fn run(&mut self,step:components::Step,s:&Source,b:&ComponentBudget,o:&mut dyn FnMut()->Result<(Account,String)>)->Result<()>{
        use components::Step;self.control.steps.borrow_mut().push(step);if self.control.fail.get()==Some(step){return Err(refused());}
        let lease=SourceLease::Retained(s,b);let f=self.f;
        match step{
            Step::Binaries=>binaries::perform_lease(lease,o,|_|Ok(()),|_|Ok(())),
            Step::Review=>review_bundle::perform_lease(lease,o,|e|RbInput::open(f,e,RbCtl::default()),|_|ri_open(f,ri_calls(),false,false)),
            Step::Application=>application_bundle::perform_lease(lease,o,ab_apps(f),|e|AbInput::open(f,e,AbCtl::default()),|e|AbNativeStandIn::open(f,e,true,AbCtl::default()),|e|AbNativeStandIn::open(f,e,false,AbCtl::default())),
            Step::Layout=>service_layout::retained(s,b,o),Step::Jobs=>service_jobs::prepare_lease(lease,o,|_|Ok(())),Step::Launchd=>service_launchd::perform_lease(lease,launchd_directory(f),o,|_|Ok(())),
        }
    }
    fn verified(&mut self,s:&Source,b:&ComponentBudget,jobs:crate::proxy::service_check::JobState,o:&mut dyn FnMut()->Result<(Account,String)>,action:&mut dyn FnMut()->Result<()>)->Result<()>{
        if self.control.verify_error.get(){return Err(refused());}let app=AbNativeStandIn::open(self.f,&s.runtime_binding.installed_application()?,false,AbCtl::default())?;let review=RiTree::open(self.f)?;
        let result=(||{for after in [false,true]{b.check()?;s.check()?;assert!(o()?==(s.account,s.machine.clone()));jobs_reader(self.f)?;
            match jobs{crate::proxy::service_check::JobState::Prepared=>self.require_undiscovered(s)?,crate::proxy::service_check::JobState::Published=>{launchd_reader(self.f)?;},
                crate::proxy::service_check::JobState::Recovering => return Err(refused())}
            review.check()?;use review_layout::Admission;app.check()?;if !after&&!self.control.skip_action.get(){action()?;}}Ok(())})();
        let a=review.close();let c=review_layout::Admission::close(app);let result=result.and(a).and(c);self.control.verified_closed.set(true);result
    }
    fn close(self)->Result<()>{self.control.closes.set(self.control.closes.get()+1);let a=self.apps.close();let b=self.global.close();a.and(b)?;if self.control.close_error.get(){Err(refused())}else{Ok(())}}
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_executes_all_six_real_producers_and_binds_exact_receipts(){
    let f=co_fixture();let c=CoCtl::default();co_prepare(&f,c.clone()).unwrap();assert_eq!(*c.steps.borrow(),vec![components::Step::Binaries,components::Step::Review,components::Step::Application,components::Step::Layout,components::Step::Jobs,components::Step::Launchd]);assert_eq!(c.closes.get(),1);
    let value:serde_json::Value=serde_json::from_slice(&fs::read(co_complete(&f)).unwrap()).unwrap();assert_eq!(value["kind"],"macos-component-files");assert_eq!(value["intent_sha256"],crate::sha256_hex(&fs::read(co_intent(&f)).unwrap()));assert_eq!(value["files"].as_array().unwrap().len(),15);assert!(ab_expected(&f).exists()&&rb_complete(&f).exists()&&binary_complete(&f).exists());launchd_reader(&f).unwrap();
    for path in [co_intent(&f),co_complete(&f)]{let m=fs::metadata(path).unwrap();assert_eq!((m.uid(),m.gid(),m.nlink(),m.mode()&0o7777),(0,0,1,0o600));}let source=f.source().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_rejects_prior_progress_and_prepared_layout_before_intent(){
    for kind in 0..4{let f=co_fixture();let path=match kind{0=>co_intent(&f),1=>co_complete(&f),2=>f.installation().join("service-layout.prepared.json"),_=>f.path().join(".service-layout.pending")};if kind==3{fs::create_dir(&path).unwrap();}else{fs::write(&path,b"preserve").unwrap();}let inode=fs::metadata(&path).unwrap().ino();let c=CoCtl::default();assert!(co_prepare(&f,c.clone()).is_err());assert!(c.steps.borrow().is_empty());assert_eq!(fs::metadata(&path).unwrap().ino(),inode);if kind>1{assert!(!co_intent(&f).exists());}}
    let f=co_fixture();prepare_layout(&f).unwrap();assert!(co_prepare(&f,CoCtl::default()).is_err());assert!(!co_intent(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_rejects_public_app_and_global_job_collisions_before_intent(){
    for kind in 0..5{let f=co_fixture();let path=match kind{0=>ab_bundle(&f),1=>f.path().join("service-jobs"),2=>launchd_path(&f).join(crate::proxy::service_launchd::names()[0].1),3=>f.path().join("Milvago Review.app"),_=>ab_expected(&f)};fs::write(&path,b"preserve").unwrap();assert!(co_prepare(&f,CoCtl::default()).is_err());assert!(!co_intent(&f).exists());assert_eq!(fs::read(path).unwrap(),b"preserve");}
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_failure_at_each_stage_stops_without_adoption_or_rollback(){
    use components::Step;let steps=[Step::Binaries,Step::Review,Step::Application,Step::Layout,Step::Jobs,Step::Launchd];
    for(i,step)in steps.into_iter().enumerate(){let f=co_fixture();let c=CoCtl::default();c.fail.set(Some(step));assert!(co_prepare(&f,c.clone()).is_err());assert_eq!(c.steps.borrow().len(),i+1);assert_eq!(c.closes.get(),1);assert!(co_intent(&f).exists()&&!co_complete(&f).exists());assert_eq!(binary_complete(&f).exists(),i>0);let old=fs::read(co_intent(&f)).unwrap();assert!(co_prepare(&f,CoCtl::default()).is_err());assert_eq!(fs::read(co_intent(&f)).unwrap(),old);}
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_cannot_rearm_a_captured_monotonic_policy_deadline(){
    let f=co_fixture();let source=f.source().unwrap();source.check().unwrap();let mut budget=ComponentBudget::capture(&source).unwrap();budget.policy=budget.policy.elapsed_for_test();assert!(tls_policy::current_budget(source.current_state()).is_ok());assert!(service_layout::retained(&source,&budget,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.installation().join("service-layout.intent.json").exists());source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_retains_original_source_locks_through_every_producer(){
    let f=co_fixture();let c=CoCtl::default();let mut locked=0;components::perform(f.source().unwrap(),||{if !c.steps.borrow().is_empty(){assert!(f.source().is_err());locked+=1;}Ok((ACCOUNT,MACHINE.into()))},co_stages(&f,c.clone())).unwrap();assert!(locked>10);let source=f.source().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_guid_and_machine_drift_after_first_stage_prevents_next_stage(){
    for machine in [false,true]{let f=co_fixture();let c=CoCtl::default();let mut changed=false;let result=components::perform(f.source().unwrap(),||{if binary_complete(&f).exists(){changed=true;Ok(if machine{(ACCOUNT,"macos|cd123456-1234-4321-abcd-0123456789ab".into())}else{(changed_record(false),MACHINE.into())})}else{Ok((ACCOUNT,MACHINE.into()))}},co_stages(&f,c.clone()));assert!(result.is_err()&&changed);assert!(!rb_complete(&f).exists()&&!co_complete(&f).exists());}
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_retained_receipt_mutation_after_all_steps_never_acknowledges(){
    let f=co_fixture();let c=CoCtl::default();let mut changed=false;let result=components::perform(f.source().unwrap(),||{if c.steps.borrow().len()==6&&!changed&&launchd_receipt(&f).exists(){changed=true;fs::write(binary_complete(&f),b"changed").unwrap();}Ok((ACCOUNT,MACHINE.into()))},co_stages(&f,c.clone()));assert!(result.is_err()&&changed);assert!(!co_complete(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_final_verifier_must_execute_and_survive_the_publication_callback(){
    for skip in [false,true]{let f=co_fixture();let c=CoCtl::default();c.skip_action.set(skip);c.verify_error.set(!skip);assert!(co_prepare(&f,c.clone()).is_err());assert_eq!(c.steps.borrow().len(),6);assert!(!co_complete(&f).exists());assert_eq!(c.closes.get(),1);}
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_late_close_error_preserves_completion_without_ack(){let f=co_fixture();let c=CoCtl::default();c.close_error.set(true);assert!(co_prepare(&f,c).is_err());assert!(co_complete(&f).exists());assert!(co_prepare(&f,CoCtl::default()).is_err());}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_interruption_faults_leave_explicit_uncertain_progress(){
    for fault in [files::Fault::ComponentsIntent,files::Fault::ComponentsStep,files::Fault::ComponentsComplete,files::Fault::ComponentsAck]{let f=co_fixture();files::inject(fault);assert!(co_prepare(&f,CoCtl::default()).is_err()&&files::fault_consumed());assert!(co_intent(&f).exists());assert_eq!(co_complete(&f).exists(),matches!(fault,files::Fault::ComponentsComplete|files::Fault::ComponentsAck));assert!(co_prepare(&f,CoCtl::default()).is_err());}
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_preserves_tighter_fsize_and_original_operation_deadline_before_intent(){
    let f=co_fixture();let mut old=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut old)},0);let tight=libc::rlimit{rlim_cur:16383,rlim_max:old.rlim_max};assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&tight)},0);let result=co_prepare(&f,CoCtl::default());assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&old)},0);assert!(result.is_err()&&!co_intent(&f).exists());
    let mut source=f.source().unwrap();assert!(Phase::Components.restore_started(&mut source,Instant::now()-std::time::Duration::from_secs(30)).is_err());assert!(components::perform(source,||Ok((ACCOUNT,MACHINE.into())),co_stages(&f,CoCtl::default())).is_err());assert!(!co_intent(&f).exists());
}

#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_refuses_completion_changed_during_last_producer_observer_before_capture(){
    for kind in 0..3{let f=co_fixture();let c=CoCtl::default();let path=match kind{0=>binary_complete(&f),1=>rb_complete(&f),_=>ab_complete(&f)};let mut changed=false;let result=components::perform(f.source().unwrap(),||{if path.exists()&&!changed{changed=true;fs::write(&path,b"not JSON").unwrap();}Ok((ACCOUNT,MACHINE.into()))},co_stages(&f,c.clone()));assert!(result.is_err()&&changed);assert!(!co_complete(&f).exists());assert_eq!(c.closes.get(),1);}
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_has_no_observer_callback_after_native_verification_has_closed(){
    let f=co_fixture();let c=CoCtl::default();let mut changed=false;components::perform(f.source().unwrap(),||{if c.verified_closed.get(){changed=true;fs::write(ab_bundle(&f).join("Contents/Info.plist"),b"changed").unwrap();}Ok((ACCOUNT,MACHINE.into()))},co_stages(&f,c.clone())).unwrap();assert!(c.verified_closed.get()&&!changed);assert!(co_complete(&f).exists());
}
#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_last_observer_mutation_is_checked_while_native_handles_are_retained(){
    let f=co_fixture();let c=CoCtl::default();let mut changed=false;let result=components::perform(f.source().unwrap(),||{if co_complete(&f).exists()&&!changed{assert!(!c.verified_closed.get());changed=true;fs::write(ab_bundle(&f).join("Contents/Info.plist"),b"changed").unwrap();}Ok((ACCOUNT,MACHINE.into()))},co_stages(&f,c.clone()));assert!(result.is_err()&&changed);assert!(co_complete(&f).exists());assert_eq!(c.closes.get(),1);
}

#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_jobs_and_launchd_intents_remain_original_through_late_phase_callbacks(){
    for launchd in [false,true]{for target in 1..=6{let f=co_fixture();let c=CoCtl::default();let path=if launchd{launchd_intent(&f)}else{jobs_intent(&f)};let mut count=0;let mut changed=false;let result=components::perform(f.source().unwrap(),||{let visible=if launchd{launchd_receipt(&f).exists()}else{jobs_output(&f).exists()};if visible&&!changed{count+=1;if count==target{changed=true;fs::write(&path,b"not JSON").unwrap();}}Ok((ACCOUNT,MACHINE.into()))},co_stages(&f,c.clone()));assert!(result.is_err()&&changed,"launchd={launchd} callback={target} observed={count}");assert!(!co_complete(&f).exists());assert_eq!(c.closes.get(),1);}}
}

#[test]#[ignore="isolated CHOWN-only complete component coordination"]
fn macos_components_root_byte_identical_journal_or_public_receipt_replacement_before_capture_refuses(){
    for(kind,target)in [(0,2),(1,2),(2,3),(2,4)]{let f=co_fixture();let c=CoCtl::default();let path=match kind{0=>f.installation().join("service-layout.complete.json"),1=>jobs_output(&f).join("publication.json"),_=>launchd_receipt(&f)};let mut count=0;let mut changed=false;let result=components::perform(f.source().unwrap(),||{if path.exists()&&!changed{count+=1;if count==target{changed=true;let bytes=fs::read(&path).unwrap();let temp=path.with_extension("replacement");fs::write(&temp,bytes).unwrap();fs::set_permissions(&temp,fs::Permissions::from_mode(if kind==0{0o600}else{0o644})).unwrap();fs::rename(temp,&path).unwrap();}}Ok((ACCOUNT,MACHINE.into()))},co_stages(&f,c.clone()));assert!(result.is_err()&&changed,"kind={kind} callback={target} observed={count}");assert!(!co_complete(&f).exists());assert_eq!(c.closes.get(),1);}
}
