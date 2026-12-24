fn release_coordinator_clock()->QuotaClock<'static>{
    let clock=QuotaClock::new();clock.stamp.borrow_mut().boot=uuid::Uuid::from_bytes([17;16]);clock
}
fn release_coordinator_historical(f:&Fixture,i:&Identity,mode:u8){
    use crate::proxy::service_jobs::CoordinatorJob;
    let global=launchd_directory(f);let lifecycle=network_lifecycle::Context::capture(i).unwrap();let pins=network_coordinator::pins(&i.runtime_binding.lifecycle_peers().unwrap(),lifecycle).unwrap();
    let prepared=preparation::RetirementEvidence::capture(i).unwrap().unwrap();let bundle=i.runtime_binding.service_jobs_data().unwrap();
    let publication=files::service_launchd::reopen_origin(&i.public,&i.installation,&global,service_launchd::stamp(i),prepared.witness(),&bundle).unwrap();
    let job=if mode==4{CoordinatorJob::legacy(&pins)}else{CoordinatorJob::new(&pins)}.unwrap();
    let context=files::network_job::Context{installation:lifecycle.digest(),release:i.runtime_binding.release_commitment(),preparation:prepared.witness(),publication:publication.witnesses(),job:job.commitment(),directory:crate::proxy::service_launchd::Node::of_file(&File::open(launchd_path(f)).unwrap()).unwrap()};
    let seed=dq::Seed::capture(i).unwrap();
    let lock=files::network_job::Lock::acquire(&i.installation,&||i.check()).unwrap();let entry=files::network_job::Lock::acquire_entry(&i.installation,&||i.check()).unwrap();entry.close().unwrap();lock.close().unwrap();
    if mode==4{
        #[derive(serde::Serialize)]struct Intent{schema:u32,operation:uuid::Uuid,context:files::network_job::Context}
        #[derive(serde::Serialize)]struct Witness{node:crate::proxy::service_launchd::Node,modified:[i64;2]}
        #[derive(serde::Serialize)]struct Prepared{schema:u32,intent:[u8;32],file:Witness}
        #[derive(serde::Serialize)]struct Published{schema:u32,prepared:[u8;32],job:[u8;32]}
        let intent=i.installation.create_leased("network-job.intent.json",&serde_json::to_vec(&Intent{schema:1,operation:uuid::Uuid::new_v4(),context:context.clone()}).unwrap(),0o600,&||i.operation().check()).unwrap();
        let file=files::network_job::entry(&global,&job,&||i.check()).unwrap();let path=launchd_path(f).join(CoordinatorJob::names().0);let metadata=fs::metadata(&path).unwrap();
        let witness=Witness{node:crate::proxy::service_launchd::Node::of_file(&File::open(path).unwrap()).unwrap(),modified:[metadata.mtime(),metadata.mtime_nsec()]};
        let staged=i.installation.create_leased("network-job.prepared.json",&serde_json::to_vec(&Prepared{schema:1,intent:intent.witness(),file:witness}).unwrap(),0o600,&||i.operation().check()).unwrap();
        let file=files::network_job::promote(&global,file,&||i.check(),&||i.operation().check()).unwrap();
        i.installation.create_leased("network-job.published.json",&serde_json::to_vec(&Published{schema:1,prepared:staged.witness(),job:context.job}).unwrap(),0o600,&||i.operation().check()).unwrap().close().unwrap();
        file.close().unwrap();staged.close().unwrap();intent.close().unwrap();
    }else{
        let published=files::network_job::publish(&i.installation,&global,context.clone(),&job,&seed,&||i.check(),&||i.operation().check()).unwrap();
        if !i.public.has_entry(crate::proxy::service_launchd::RELEASE_MUTATION).unwrap(){
            let clock=release_coordinator_clock();let run=uuid::Uuid::from_bytes([18;16]).to_string();let envelope=quota_signed(i,&clock,100,true,Some(&run));
            let guard=||i.check();let lease=||i.operation().check();
            let pending=published.with_host_quota(i,&global,&envelope,&clock,true,&guard,&lease,|_,check|{check()?;Ok(())}).unwrap();
            assert!(matches!(pending.finish().unwrap(),dq::Outcome::Collected(())));
        }
        published.close().unwrap();
    }
    publication.close().unwrap();prepared.close().unwrap();
    if mode==3{global.close().unwrap();return;}
    let origin=freeze_files::Origin::open(&i.installation,&global,context.clone(),&pins,&seed).unwrap();let mut journal=freeze_files::Journal::begin(&i.installation,&global,origin,&||i.check()).unwrap();
    journal.withdraw(&i.installation,&global,&||i.check(),&||i.operation().check()).unwrap();journal.observed(&i.installation,&global,uuid::Uuid::from_bytes([17;16]),[13;32],&||i.check()).unwrap();
    if mode==2{
        let plan=journal.generation_plan(i,&global).unwrap();let clock=release_coordinator_clock();
        let published=ng::publish_successor(i,&global,&mut journal,plan,&clock,&||i.check(),||i.operation().check()).unwrap().finish(&i.installation,&global).unwrap();published.close().unwrap();journal.close().unwrap();
        let origin=freeze_files::Origin::open(&i.installation,&global,context,&pins,&seed).unwrap();journal=freeze_files::Journal::begin(&i.installation,&global,origin,&||i.check()).unwrap();
        journal.withdraw(&i.installation,&global,&||i.check(),&||i.operation().check()).unwrap();journal.observed(&i.installation,&global,uuid::Uuid::from_bytes([17;16]),[14;32],&||i.check()).unwrap();
    }
    journal.close().unwrap();global.close().unwrap();
}
fn release_coordinator_ready(mode:u8)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    let(f,locks,mut swap)=release_ready_fixture_coordinator(false,true,true,Some((4,true)),mode);release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");
    swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.prepare_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_launchd_metadata(&||Ok(()),&||Ok(())).unwrap();swap.archive_start_records(&||Ok(()),&||Ok(())).unwrap();(f,locks,swap)
}
fn release_coordinator_initial(f:&Fixture)->dq::Initialization{
    let v:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("network-job.intent.json")).unwrap()).unwrap();serde_json::from_value(v["quota"].clone()).unwrap()
}
fn release_coordinator_reopen(f:&Fixture,swap:&release_runtime::RuntimeSwap,sequence:u64){
    let i=swap.identity().unwrap();let global=launchd_directory(f);let selected=ng::VerifiedSelection::open(&i.installation).unwrap();let plan=selected.plan();assert_eq!(plan.sequence,sequence);assert_eq!(plan.context.release,i.runtime_binding.release_commitment());assert!(plan.release.is_some());
    let edge=plan.release.as_ref().unwrap();assert_ne!(edge.previous.release,plan.context.release);assert_ne!(edge.pins.context,plan.pins.context);
    let job=crate::proxy::service_jobs::CoordinatorJob::new(&plan.pins).unwrap();let published=files::network_job::reopen(&i.installation,&global,plan.context.clone(),&job).unwrap();published.release_quota(i,&global).unwrap();published.close().unwrap();selected.close().unwrap();global.close().unwrap();assert!(f.source().is_err());
}
#[test]#[ignore="isolated legacy-to-current coordinator publication retains the real original quota and enrollment"]
fn macos_release_coordinator_root_legacy_publication_rebinds_without_resetting_quota(){
    let(f,locks,mut swap)=release_coordinator_ready(1);let initial=release_coordinator_initial(&f);let before=quota_plain(&f,swap.identity().unwrap(),&initial);assert_eq!(before["ledger"]["used_runs"].as_object().unwrap().len(),1);
    let key=fs::read(f.registration().join("state.key")).unwrap();let anchor=fs::read(f.private()).unwrap();
    swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();assert_ne!(swap.coordinator_plan_witness(&||Ok(()),&||Ok(())).unwrap(),[0;32]);
    swap.fixture_publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();release_coordinator_reopen(&f,&swap,1);
    let after=quota_plain(&f,swap.identity().unwrap(),&initial);assert_eq!(before["ledger"],after["ledger"]);assert_eq!(key,fs::read(f.registration().join("state.key")).unwrap());assert_eq!(anchor,fs::read(f.private()).unwrap());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated prior generation and archived head remain in a verified cross-release chain"]
fn macos_release_coordinator_root_existing_generation_retains_its_history_and_quota(){
    let(f,locks,mut swap)=release_coordinator_ready(2);let initial=release_coordinator_initial(&f);let before=quota_plain(&f,swap.identity().unwrap(),&initial);
    swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();let plan=swap.fixture_coordinator_plan().unwrap();assert!(matches!(plan.predecessor,ng::Predecessor::Generation{..}));
    swap.fixture_publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();release_coordinator_reopen(&f,&swap,2);assert_eq!(before["ledger"],quota_plain(&f,swap.identity().unwrap(),&initial)["ledger"]);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated legacy without any quota initializes once under the retained original lineage"]
fn macos_release_coordinator_root_legacy_uninitialized_quota_is_not_invented_as_existing(){
    let(f,locks,mut swap)=release_coordinator_ready(4);assert!(!f.installation().join(dq::CURRENT).exists());swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();assert!(!f.installation().join(dq::CURRENT).exists());
    assert!(matches!(swap.fixture_coordinator_plan().unwrap().quota,ng::QuotaPlan::Initialize{..}));swap.fixture_publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();release_coordinator_reopen(&f,&swap,1);assert!(f.installation().join(dq::CURRENT).exists());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated preparation adds only its durable private plan, preserves existing data and remains reversible before publication"]
fn macos_release_coordinator_root_preparation_journals_plan_and_can_restore_code(){
    let(f,locks,mut swap)=release_coordinator_ready(1);let before=fs::read(f.installation().join(dq::CURRENT)).unwrap();let existing=fs::read_dir(f.installation()).unwrap().map(|e|{let e=e.unwrap();let p=e.path();let m=fs::metadata(&p).unwrap();let bytes=if m.is_file(){Some(fs::read(&p).unwrap())}else{None};(p,m.ino(),m.mode(),m.uid(),m.gid(),bytes)}).collect::<Vec<_>>();
    swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();assert_eq!(existing.len()+1,fs::read_dir(f.installation()).unwrap().count());assert!(f.installation().join(files::coordinator_freeze::release::PLAN).is_file());
    for(p,inode,mode,uid,gid,bytes)in existing{let m=fs::metadata(&p).unwrap();assert_eq!((m.ino(),m.mode(),m.uid(),m.gid()),(inode,mode,uid,gid));if let Some(bytes)=bytes{assert_eq!(fs::read(p).unwrap(),bytes);}}
    assert_eq!(before,fs::read(f.installation().join(dq::CURRENT)).unwrap());assert!(!f.installation().join(ng::STORE).exists());assert!(!launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1).exists());
    assert!(swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated a parsed edge cannot select the ordinary same-release publisher or alter the bound scope"]
fn macos_release_coordinator_root_rejects_ordinary_admission_and_changed_target_facts(){
    let(f,locks,mut swap)=release_coordinator_ready(1);swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();let original=swap.fixture_coordinator_plan().unwrap();swap.fixture_validate_coordinator(&original,false).unwrap();assert!(swap.fixture_validate_coordinator(&original,true).is_err());
    for case in 0..9{let mut plan=original.clone();match case{
        0=>plan.release=None,1=>plan.release.as_mut().unwrap().operation=uuid::Uuid::new_v4(),2=>plan.release.as_mut().unwrap().previous.release=[31;32],3=>plan.release.as_mut().unwrap().pins.agent=[32;20],4=>plan.release.as_mut().unwrap().lineage=[0;32],5=>plan.context.preparation=[33;32],6=>plan.context.publication[0]=[34;32],7=>plan.pins.agent=[35;20],
        _=>{let i=swap.identity().unwrap();let seed=dq::Seed::capture(i).unwrap();let ng::Predecessor::Legacy{origin,freeze,..}=plan.predecessor else{panic!("legacy fixture")};plan.quota=ng::QuotaPlan::Initialize{initialization:dq::Initialization::new(&seed,plan.id).unwrap(),legacy:origin,freeze};},
    }assert!(swap.fixture_validate_coordinator(&plan,false).is_err(),"case {case}");}
    assert!(!f.installation().join(ng::STORE).exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated original lease failure cannot prepare a new coordinator generation"]
fn macos_release_coordinator_root_expired_lease_cannot_create_a_plan(){
    let(f,locks,mut swap)=release_coordinator_ready(1);assert!(swap.prepare_coordinator_metadata(&||Ok(()),&||Err(refused())).is_err());assert!(swap.coordinator_plan_witness(&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join(ng::STORE).exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated real current startup archive is required before coordinator planning"]
fn macos_release_coordinator_root_requires_all_current_readiness_before_planning(){
    let(f,locks,mut swap)=release_ready_fixture_coordinator(false,true,true,Some((4,true)),1);assert!(swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).is_err());assert!(!f.installation().join(ng::STORE).exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated named archive inode substitution is refused after capture"]
fn macos_release_coordinator_root_refuses_substituted_historical_file(){
    let(f,locks,mut swap)=release_coordinator_ready(1);let path=f.installation().join(freeze_files::ARCHIVE);let bytes=fs::read(&path).unwrap();fs::rename(&path,f.installation().join("kept-coordinator-inode")).unwrap();fs::write(&path,&bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).is_err());assert_eq!(inode,fs::metadata(&path).unwrap().ino());assert_eq!(bytes,fs::read(path).unwrap());assert!(!f.installation().join(ng::STORE).exists());assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated publication preserves a foreign global coordinator file without adopting it"]
fn macos_release_coordinator_root_preserves_foreign_global_publication(){
    let(f,locks,mut swap)=release_coordinator_ready(1);swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();let path=launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1);fs::write(&path,b"foreign-preserve").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(swap.fixture_publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert_eq!(inode,fs::metadata(&path).unwrap().ino());assert_eq!(fs::read(path).unwrap(),b"foreign-preserve");assert!(!f.installation().join(ng::STORE).exists());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated partial forward publication preserves its records and never rolls code backwards"]
fn macos_release_coordinator_root_interrupted_forward_publication_retains_the_fence(){
    for point in [files::Fault::GenerationPlanned,files::Fault::GenerationPrepared,files::Fault::GenerationPublished,files::Fault::GenerationBeforeHead]{
        let(f,locks,mut swap)=release_coordinator_ready(1);swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();files::inject(point);
        assert!(swap.fixture_publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(files::fault_consumed());assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(!application_activation_clear(f.path()));release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated verified current selection refuses changed persisted release-history facts"]
fn macos_release_coordinator_root_reopened_history_rejects_altered_edges(){
    for case in 0..3{
        let(f,locks,mut swap)=release_coordinator_ready(1);swap.prepare_coordinator_metadata(&||Ok(()),&||Ok(())).unwrap();let id=swap.fixture_coordinator_plan().unwrap().id;swap.fixture_publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
        let path=f.installation().join(ng::STORE).join(id.to_string()).join(ng::INTENT);let mut value:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();match case{0=>value["plan"]["release"]["previous"]["release"]=serde_json::json!(vec![41u8;32]),1=>{value["plan"].as_object_mut().unwrap().remove("release");},_=>value["plan"]["release"]["lineage"]=serde_json::json!(vec![0u8;32])};fs::write(path,serde_json::to_vec(&value).unwrap()).unwrap();let root=RootDirectory::fixture(&f.installation(),true).unwrap();assert!(ng::VerifiedSelection::open(&root).is_err());root.close().unwrap();
    }
}
#[test]#[ignore="isolated coordinator capture never creates a missing retirement observation or stops a live file"]
fn macos_release_coordinator_root_capture_requires_complete_existing_frozen_evidence(){
    for case in 0..4{
        let(f,locks,mut swap,_,_)=release_binary_fixture_start(true,true,true,true,true,false,true,true,Some((4,true)));swap.rollback(&||Ok(()),&||Ok(())).unwrap();
        let i=swap.identity().unwrap();release_coordinator_historical(&f,i,if case==0{3}else{1});
        match case{1=>fs::remove_file(f.installation().join("network-freeze.observed.json")).unwrap(),2=>fs::write(f.installation().join("network-freeze.observed.json"),b"\x89PNG\r\n\x1a\n").unwrap(),3=>{let path=f.installation().join("network-job.intent.json");let mut v:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();v["context"]["release"]=serde_json::json!(vec![51u8;32]);fs::write(path,serde_json::to_vec(&v).unwrap()).unwrap();},_=>{}}
        let fence=f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION);let before=fs::read(&fence).unwrap();let network_fence=f.installation().join(freeze_files::FENCE);let existed=network_fence.exists();
        let replacement=i.runtime_binding.replacement().unwrap();assert!(files::coordinator_freeze::release::Retained::capture(i,&replacement,replacement.budget(i.operation()).unwrap(),launchd_directory(&f),uuid::Uuid::new_v4(),&||i.check(),&||i.operation().check()).is_err(),"case {case}");
        assert_eq!(fs::read(fence).unwrap(),before);assert_eq!(network_fence.exists(),existed);assert!(!f.installation().join(ng::STORE).exists());release_binary_close(swap,locks);
    }
}
