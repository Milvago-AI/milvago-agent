// Real file producers and independent service reads; native signing/boot/users
// remain substituted. Runtime View transitions have their separate root tests.
struct ParentDriverObserver<'a>{fixture:&'a Fixture,control:ParentCodeControl,tls:bool}
impl release_parent::driver::Observer for ParentDriverObserver<'_>{
    type Code=ParentCodeObservation;
    fn code<'a>(&mut self,i:&'a Identity,v:&release_parent::View,guard:&impl Fn()->Result<()>)->Result<release_parent::code::Retained<'a,Self::Code>>{
        release_parent::code::Retained::open(v,i,|_|Ok(ParentCodeObservation::open(self.fixture,self.control.clone())),guard)
    }
    fn user(&self,uid:u32)->Result<crate::proxy::review_user::Identity>{Ok(review_identity(uid))}
    fn service<'c>(&mut self,context:release_parent::metadata::ReadContext,i:&Identity,v:&release_parent::View,code:&mut release_parent::code::Retained<'_,Self::Code>,original:&'c crate::proxy::clock::Cap,guard:&impl Fn()->Result<()>)->Result<release_parent::metadata::ParentService<'c>>{
        let mut launcher=ParentServiceLauncher::new(self.fixture,if self.tls{"nonce-parent-tls"}else{"nonce-parent-no-tls"});
        let value=context.observe(i,v,code,original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,guard)?;parent_service_oracle(self.fixture,launcher.proof.unwrap());Ok(value)
    }
}
fn parent_driver_fixture(tls:bool,mode:u8)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,release_parent::driver::Captured,release_parent::metadata::FinalMetadata,crate::proxy::clock::Cap,std::collections::BTreeSet<i32>){
    // Select the existing complete-operation ceiling once, before either
    // original identity is loaded. Both identities keep this exact origin.
    let budget=BootstrapBudget::complete().unwrap();
    let held=std::cell::RefCell::new(None);
    let(f,locks,parent,view,swap)=parent_context_fixture_network_budget(tls,None,true,true,true,Some((4,true)),mode,true,Some(budget),|f,source,op,observation,publication|{
        let(capture,_)=crate::proxy::clock::Capture::fixture(1).unwrap();let original=capture.cap(std::time::Duration::from_secs(180)).unwrap();let next=source.runtime_binding.replacement().unwrap().requests().unwrap().1;
        let expected=source.runtime_binding.successor_requirements(&next).unwrap();let shadow=release_parent::View::capture_pair(source,op,source.runtime_binding.successor_requirements(&next).unwrap(),observation,publication).unwrap();let before=parent_jobs_fds(f);
        let layouts=release_parent::metadata::capture_layouts(source,op,&expected,observation,publication,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let components=release_parent::metadata::capture_components(source,op,&expected,observation,publication,&||Ok(())).unwrap();
        let read=release_parent::metadata::capture_read_context(source,op,&expected,observation,publication,|_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),&||Ok(())).unwrap();
        let preparation=release_parent::metadata::capture_preparation(source,op,&expected,observation,publication,&||Ok(())).unwrap();let launchd=release_parent::metadata::capture_launchd(source,launchd_directory(f),op,&expected,observation,publication,&||Ok(())).unwrap();let final_data=release_parent::metadata::capture_final_metadata(source,&shadow,launchd_directory(f),release_lifecycle_boot(),&||Ok(())).unwrap();
        let owned=parent_jobs_fds(f).difference(&before).copied().collect();shadow.close().unwrap();*held.borrow_mut()=Some(((layouts,components,read,preparation,launchd),final_data,original,owned));
    });let(captured,final_data,original,owned)=held.into_inner().unwrap();assert_eq!((parent.operation().started,parent.operation().deadline),(budget.started,budget.deadline));let child=swap.identity().unwrap().operation();assert_eq!((child.started,child.deadline),(budget.started,budget.deadline));(f,locks,parent,view,swap,captured,final_data,original,owned)
}
fn parent_driver_step(f:&Fixture,driver:&mut release_parent::driver::Driver<'_,'_,ParentCodeObservation>,observer:&mut ParentDriverObserver<'_>,step:release_mutation::Step,owned:&mut std::collections::BTreeSet<i32>)->Result<[u8;32]>{
    let before=parent_jobs_fds(f);let value=driver.observe(step,observer,&||Ok(()));let after=parent_jobs_fds(f);owned.retain(|fd|after.contains(fd));owned.extend(after.difference(&before));value
}
fn parent_driver_metadata(f:&Fixture,swap:&mut release_runtime::RuntimeSwap,tls:bool){
    swap.prepare_component_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_component_metadata(&||Ok(()),&||Ok(())).unwrap();release_ready_observe(f,swap,tls,if tls{"nonce-release-tls"}else{"nonce-release-no-tls"});
    parent_preparation_apply(swap);parent_launchd_apply(swap,true);parent_final_apply(swap);
}
fn parent_driver_close(f:&Fixture,locks:[File;2],parent:Identity,swap:release_runtime::RuntimeSwap,owned:&std::collections::BTreeSet<i32>,broken:bool){
    parent_final_owned(f,owned);if broken{assert!(swap.close().is_err());}else{swap.close().unwrap();}parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
fn parent_driver_choice_bytes(facts:&files::release_commit::Facts)->Vec<u8>{
    #[derive(serde::Serialize)]struct Envelope<'a>{schema:u32,kind:&'static str,edition:&'static str,facts:&'a files::release_commit::Facts}
    serde_json::to_vec(&Envelope{schema:1,kind:"macos_release_commit",edition:crate::extension_update::EDITION,facts}).unwrap()
}
#[test]#[ignore="isolated old parent observes the actual commit and new selection before accepting Done; original quotas/history/TLS and fence remain"]
fn macos_parent_driver_root_actual_commit_publication_and_done(){
    for(tls,mode)in[(false,1),(true,2),(false,4)]{
        let started=Instant::now();
        let(f,locks,parent,view,mut swap,captured,final_data,original,mut owned)=parent_driver_fixture(tls,mode);let control=ParentCodeControl::default();let mut observer=ParentDriverObserver{fixture:&f,control:control.clone(),tls};
        let mut driver=release_parent::driver::Driver::after_runtime(&parent,view,captured,final_data,&original).unwrap();parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Code,&mut owned).unwrap();
        parent_driver_metadata(&f,&mut swap,tls);parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Metadata,&mut owned).unwrap();
        eprintln!("driver mode={mode} metadata_s={:.3}",started.elapsed().as_secs_f64());swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let decision=parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();assert_eq!(decision,swap.decision_witness(&||Ok(()),&||Ok(())).unwrap());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());
        swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();let published=parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();assert_eq!(published,swap.coordinator_publication_witness(&||Ok(()),&||Ok(())).unwrap());
        eprintln!("driver mode={mode} published_s={:.3}",started.elapsed().as_secs_f64());driver.completed(release_mutation::Outcome::Applied,published,&observer,&||Ok(())).unwrap();assert!(!application_activation_clear(f.path()));assert!(f.source().is_err());eprintln!("driver mode={mode} close_s={:.3}",started.elapsed().as_secs_f64());driver.close(&observer,&||Ok(())).unwrap();parent_code_closed(&control);parent_driver_close(&f,locks,parent,swap,&owned,false);
    }
}
#[test]#[ignore="isolated PNG, canonical false choice facts or a same-byte foreign decision cannot be acknowledged; original evidence is preserved"]
fn macos_parent_driver_root_forged_or_replaced_choice_is_terminal(){
    for case in 0..3{
        let(f,locks,parent,view,mut swap,captured,final_data,original,mut owned)=parent_driver_fixture(false,1);let control=ParentCodeControl::default();let mut observer=ParentDriverObserver{fixture:&f,control:control.clone(),tls:false};let mut driver=release_parent::driver::Driver::after_runtime(&parent,view,captured,final_data,&original).unwrap();
        parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Code,&mut owned).unwrap();parent_driver_metadata(&f,&mut swap,false);parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Metadata,&mut owned).unwrap();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();
        let path=f.installation().join(files::release_commit::NAME);
        if case==2{parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();retire_replace(&path);}else if case==0{fs::write(&path,b"\x89PNG\r\n").unwrap();}else{
            let mut facts=swap.fixture_commit_facts(&||Ok(()),&||Ok(())).unwrap();let before=fs::read(&path).unwrap();assert_eq!(parent_driver_choice_bytes(&facts),before);facts.origin[0]^=0x80;let bytes=parent_driver_choice_bytes(&facts);assert_ne!(bytes,before);fs::write(&path,bytes).unwrap();
        }
        let inode=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();assert!(parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).is_err(),"case {case}");driver.check_applied().unwrap();assert!(parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).is_err());assert!(driver.close(&observer,&||Ok(())).is_err());parent_code_closed(&control);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(&path).unwrap(),bytes);parent_driver_close(&f,locks,parent,swap,&owned,true);
    }
}
#[test]#[ignore="isolated an early Done with a real decision digest, or a repeated/skipped phase, cannot produce success"]
fn macos_parent_driver_root_phase_order_and_early_done_are_bound(){
    for case in 0..3{
        let(f,locks,parent,view,mut swap,captured,final_data,original,mut owned)=parent_driver_fixture(false,1);let control=ParentCodeControl::default();let mut observer=ParentDriverObserver{fixture:&f,control:control.clone(),tls:false};let mut driver=release_parent::driver::Driver::after_runtime(&parent,view,captured,final_data,&original).unwrap();
        if case==0{assert!(parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Metadata,&mut owned).is_err());}else{
            parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Code,&mut owned).unwrap();
            if case==1{assert!(parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Code,&mut owned).is_err());}else{
                parent_driver_metadata(&f,&mut swap,false);parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Metadata,&mut owned).unwrap();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();let decision=parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();assert!(driver.completed(release_mutation::Outcome::Applied,decision,&observer,&||Ok(())).is_err());
            }
        }
        driver.check_applied().unwrap();assert!(driver.completed(release_mutation::Outcome::Applied,[7;32],&observer,&||Ok(())).is_err());if case!=2{swap.rollback(&||Ok(()),&||Ok(())).unwrap();}
        assert!(driver.close(&observer,&||Ok(())).is_err());if case!=0{parent_code_closed(&control);}else{assert_eq!(control.closed.get(),0);}parent_driver_close(&f,locks,parent,swap,&owned,false);
    }
}
#[test]#[ignore="isolated a same-byte foreign selected global job after publication is preserved and cannot satisfy Done"]
fn macos_parent_driver_root_foreign_published_job_is_refused(){
    let(f,locks,parent,view,mut swap,captured,final_data,original,mut owned)=parent_driver_fixture(true,2);let control=ParentCodeControl::default();let mut observer=ParentDriverObserver{fixture:&f,control:control.clone(),tls:true};let mut driver=release_parent::driver::Driver::after_runtime(&parent,view,captured,final_data,&original).unwrap();
    parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Code,&mut owned).unwrap();parent_driver_metadata(&f,&mut swap,true);parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Metadata,&mut owned).unwrap();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();let witness=parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();
    let path=launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1);retire_replace(&path);let inode=fs::metadata(&path).unwrap().ino();let bytes=fs::read(&path).unwrap();assert!(driver.completed(release_mutation::Outcome::Applied,witness,&observer,&||Ok(())).is_err());driver.check_applied().unwrap();assert!(driver.close(&observer,&||Ok(())).is_err());parent_code_closed(&control);assert_eq!(fs::metadata(&path).unwrap().ino(),inode);assert_eq!(fs::read(&path).unwrap(),bytes);parent_driver_close(&f,locks,parent,swap,&owned,true);
}
#[test]#[ignore="isolated a lost final guard or false Done digest permanently invalidates the parent while all owned descriptions close"]
fn macos_parent_driver_root_guard_or_false_done_cannot_be_retried(){
    for lost_guard in [false,true]{
        let(f,locks,parent,view,mut swap,captured,final_data,original,mut owned)=parent_driver_fixture(false,1);let control=ParentCodeControl::default();let mut observer=ParentDriverObserver{fixture:&f,control:control.clone(),tls:false};let mut driver=release_parent::driver::Driver::after_runtime(&parent,view,captured,final_data,&original).unwrap();
        parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Code,&mut owned).unwrap();parent_driver_metadata(&f,&mut swap,false);parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Metadata,&mut owned).unwrap();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();let witness=parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();
        let mut false_witness=witness;false_witness[0]^=0x80;let guard=||if lost_guard{Err(refused())}else{Ok(())};assert!(driver.completed(release_mutation::Outcome::Applied,if lost_guard{witness}else{false_witness},&observer,&guard).is_err());driver.check_applied().unwrap();assert!(driver.completed(release_mutation::Outcome::Applied,witness,&observer,&||Ok(())).is_err());assert!(driver.close(&observer,&||Ok(())).is_err());parent_code_closed(&control);assert!(!application_activation_clear(f.path()));parent_driver_close(&f,locks,parent,swap,&owned,false);
    }
}
#[test]#[ignore="isolated a publication observation made before the actual new generation remains terminal after the child later publishes"]
fn macos_parent_driver_root_premature_publication_observation_stays_failed(){
    let(f,locks,parent,view,mut swap,captured,final_data,original,mut owned)=parent_driver_fixture(false,1);let control=ParentCodeControl::default();let mut observer=ParentDriverObserver{fixture:&f,control:control.clone(),tls:false};let mut driver=release_parent::driver::Driver::after_runtime(&parent,view,captured,final_data,&original).unwrap();
    parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Code,&mut owned).unwrap();parent_driver_metadata(&f,&mut swap,false);parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Metadata,&mut owned).unwrap();swap.record_commit(&||Ok(()),&||Ok(())).unwrap();parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).unwrap();
    assert!(parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).is_err());driver.check_applied().unwrap();swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();assert!(parent_driver_step(&f,&mut driver,&mut observer,release_mutation::Step::Commit,&mut owned).is_err());assert!(driver.close(&observer,&||Ok(())).is_err());parent_code_closed(&control);parent_driver_close(&f,locks,parent,swap,&owned,false);
}
