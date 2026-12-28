fn recovery_decision_fixture(tls:bool,mode:u8,stage:u8)->(Fixture,Identity,runtime::RecoveryRuntime,([u8;32],Option<[u8;32]>)){
    recovery_decision_fixture_with(tls, mode, stage, || BootstrapBudget::capture(std::time::Duration::from_secs(30)).unwrap())
}
fn recovery_decision_fixture_with(tls:bool,mode:u8,stage:u8,budget:impl FnOnce()->BootstrapBudget)->(Fixture,Identity,runtime::RecoveryRuntime,([u8;32],Option<[u8;32]>)){
    recovery_decision_fixture_retirement(tls, mode, stage, budget, |_, _| {})
}
fn recovery_decision_fixture_retirement(tls:bool,mode:u8,stage:u8,budget:impl FnOnce()->BootstrapBudget,retire:impl FnOnce(&Fixture,&Identity))->(Fixture,Identity,runtime::RecoveryRuntime,([u8;32],Option<[u8;32]>)){
    let(f,locks,mut swap)=release_ready_fixture_coordinator_with(tls,true,true,Some((4,true)),mode,|f,i|{i.installation.create_leased("network-lifecycle.json",&release_lifecycle_state(i,true),0o600,&||i.check()).unwrap().close().unwrap();retire(f,i);});release_ready_observe(&f,&mut swap,tls,if tls{"nonce-release-tls"}else{"nonce-release-no-tls"});parent_preparation_apply(&mut swap);parent_launchd_apply(&mut swap,true);parent_final_apply(&mut swap);swap.record_commit(&||Ok(()),&||Ok(())).unwrap();
    let decision=swap.decision_witness(&||Ok(()),&||Ok(())).unwrap();let publication=if stage==1{swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).unwrap();Some(swap.coordinator_publication_witness(&||Ok(()),&||Ok(())).unwrap())}else{if stage>=2{files::inject(match stage{2=>files::Fault::GenerationBeforeHead,3=>files::Fault::GenerationHeadReceipted,4=>files::Fault::GenerationRequestArchived,5=>files::Fault::GenerationPrepared,6=>files::Fault::GenerationPromoted,7=>files::Fault::GenerationPublished,8=>files::Fault::GenerationHeadCreated,9=>files::Fault::GenerationPlanned,10=>files::Fault::GenerationQuotaAnchor,11=>files::Fault::GenerationQuotaLedger,12=>files::Fault::GenerationQuotaReady,13=>files::Fault::GenerationJobCreated,14=>files::Fault::GenerationRequested,15=>files::Fault::GenerationDirectoryCreated,_=>unreachable!()});assert!(swap.publish_coordinator(&release_coordinator_clock(),&||Ok(()),&||Ok(())).is_err());assert!(files::fault_consumed());}None};release_binary_close(swap,locks);
    let i=recovery_runtime_load(&f,budget()).unwrap();let runtime=runtime::RecoveryRuntime::capture(&i,&||Ok(())).unwrap();(f,i,runtime,(decision,publication))
}
macro_rules! recovery_decision_case{
    ($tls:expr,$mode:expr,$stage:expr,$published:expr,|$f:ident,$i:ident,$code:ident,$cap:ident,$ctl:ident,$metadata:ident,$expected:ident,$before:ident,$healthy:ident,$pub_healthy:ident,$meta_healthy:ident|$body:block)=>{{
        let($f,$i,runtime,$expected)=recovery_decision_fixture($tls,$mode,$stage);let $cap=recovery_service_cap();let $ctl=ParentCodeControl::default();let mut $code=release_parent::code::Recovered::open(&runtime,&$i,|_|Ok(ParentCodeObservation::open(&$f,$ctl.clone())),&||Ok(())).unwrap();let prepared=release_parent::recovery_metadata::Prepared::open(&mut $code,&||Ok(())).unwrap();let catalog=release_parent::recovery_metadata::Catalog::open(&prepared,&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();
        let mut launcher=RecoveryServiceLauncher::new(&$f,if $tls{"nonce-release-tls"}else{"nonce-release-no-tls"});let mut ready=release_parent::recovery_metadata::Ready::open(&catalog,&mut $code,&$cap,|_|Ok(if $tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();ready.observe_preparation(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let publication=release_parent::recovery_metadata::Publications::open(&ready,&mut $code,launchd_directory(&$f),&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let $before=parent_jobs_fds(&$f);
        let opened=if $published{release_parent::recovery_metadata::FinalMetadata::open_published(&publication,&mut $code,launchd_directory(&$f),&|uid|Ok(review_identity(uid)),&||Ok(()))}else{release_parent::recovery_metadata::FinalMetadata::open(&publication,&mut $code,launchd_directory(&$f),&|uid|Ok(review_identity(uid)),&||Ok(()))};if let Err(error)=&opened{eprintln!("recovery metadata mode={} stage={} published={}: {error}",$mode,$stage,$published);}let $metadata=opened.ok();#[allow(unused_mut)]let mut $healthy=true;#[allow(unused_mut)]let mut $pub_healthy=true;#[allow(unused_mut)]let mut $meta_healthy=true;let _=&$expected;let _=$healthy;let _=$pub_healthy;let _=$meta_healthy;
        $body
        match $metadata{Some(metadata)=>assert_eq!(metadata.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_ok(),$meta_healthy),None=>assert!(!$meta_healthy)}
        assert_eq!(parent_jobs_fds(&$f),$before);assert_eq!(publication.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_ok(),$pub_healthy);assert_eq!(ready.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_ok(),$healthy);
        let a=catalog.close(&mut $code,&|uid|Ok(review_identity(uid)),&||Ok(()));let b=prepared.close(&mut $code,&||Ok(()));let c=$code.close(&||Ok(()));parent_code_closed(&$ctl);let d=runtime.close(&$i,&||Ok(()));if $healthy{a.unwrap();b.unwrap();c.unwrap();d.unwrap();}$i.finish().unwrap();assert!(parent_jobs_fds(&$f).is_empty());$cap.close();assert!($f.source().is_err());
    }};
}
fn recovery_decision_bytes(facts:&files::release_commit::Facts)->Vec<u8>{
    #[derive(serde::Serialize)]struct Envelope<'a>{schema:u32,kind:&'static str,edition:&'static str,facts:&'a files::release_commit::Facts}
    serde_json::to_vec(&Envelope{schema:1,kind:"macos_release_commit",edition:crate::extension_update::EDITION,facts}).unwrap()
}
#[test]#[ignore="isolated fresh prepublication and published recovery match actual durable choice/publication for legacy, generations, initial quota and TLS"]
fn macos_recovery_decision_root_real_choice_and_publication_match(){
    for(tls,mode,stage)in[(false,1,0),(false,1,1),(false,2,0),(true,2,1),(false,4,0),(false,4,1)]{recovery_decision_case!(tls,mode,stage,stage==1,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        eprintln!("recovery choice tls={tls} mode={mode} stage={stage}");let metadata=metadata.as_ref().unwrap();let snapshot=commit_snapshot(&f);let choice=release_forward_decision(&f);let quota=fs::read(f.installation().join(dq::CURRENT)).ok();let value=release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(value.witnesses(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap(),expected);value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert_eq!(release_forward_decision(&f),choice);runtime_swap_unchanged(&snapshot);assert_eq!(fs::read(f.installation().join(dq::CURRENT)).ok(),quota);assert!(!application_activation_clear(f.path()));
    });}
}
#[test]#[ignore="isolated canonical choices with forged service, old runtime or coordinator facts are rejected against independent observations"]
fn macos_recovery_decision_root_forged_canonical_facts_refuse(){
    for field in 0..3{recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let path=f.installation().join(files::release_commit::NAME);let old:serde_json::Value=serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();let mut facts:files::release_commit::Facts=serde_json::from_value(old["facts"].clone()).unwrap();match field{0=>facts.service=[7;32],1=>facts.original_runtime=[7;32],_=>facts.coordinator=[7;32]};let bytes=recovery_decision_bytes(&facts);fs::write(&path,&bytes).unwrap();assert!(release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());meta_healthy=false;assert_eq!(fs::read(path).unwrap(),bytes);
    });}
}
#[test]#[ignore="isolated missing, staged, PNG or noncanonical choices cannot be repaired or adopted"]
fn macos_recovery_decision_root_partial_or_malformed_choice_refuses(){
    for mode in 0..4{recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let path=f.installation().join(if mode==1{files::release_commit::STAGE}else{files::release_commit::NAME});if mode==0{fs::remove_file(&path).unwrap();}else if mode==3{let mut bytes=fs::read(&path).unwrap();bytes.push(b'\n');fs::write(&path,bytes).unwrap();}else{fs::write(&path,b"\x89PNG\r\n").unwrap();}let saved=fs::read(&path).ok();assert!(release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());meta_healthy=false;assert_eq!(fs::read(path).ok(),saved);
    });}
}
#[test]#[ignore="isolated symlink, FIFO and oversized decision files refuse with bounded reads and no repair"]
fn macos_recovery_decision_root_hostile_choice_types_refuse(){
    for mode in 0..3{recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let path=f.installation().join(files::release_commit::NAME);if mode==2{fs::write(&path,vec![b'x';4097]).unwrap();}else{fs::remove_file(&path).unwrap();if mode==0{std::os::unix::fs::symlink(f.installation().join(files::coordinator_freeze::release::PLAN),&path).unwrap();}else{let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(c.as_ptr(),0o600)},0);}}let m=fs::symlink_metadata(&path).unwrap();assert!(release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());meta_healthy=false;let now=fs::symlink_metadata(path).unwrap();assert_eq!((m.ino(),m.mode(),m.len()),(now.ino(),now.mode(),now.len()));
    });}
}
#[test]#[ignore="isolated prepublication and published factories cannot adopt the opposite actual state"]
fn macos_recovery_decision_root_wrong_publication_stage_refuses(){
    for stage in 0..2{recovery_decision_case!(false,2,stage,stage==0,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        assert!(metadata.is_none());pub_healthy=false;meta_healthy=false;assert_eq!(release_forward_decision(&f).1.len()>0,true);
    });}
}
#[test]#[ignore="isolated a committed interrupted publication preserves initialized quota and choice without claiming a new selected publication"]
fn macos_recovery_decision_root_partial_initialized_publication_is_preserved(){
    for published in [false,true]{recovery_decision_case!(false,4,2,published,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        assert!(metadata.is_none());pub_healthy=false;meta_healthy=false;assert!(f.installation().join(files::release_commit::NAME).exists());assert!(f.installation().join(dq::CURRENT).exists());assert!(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());
    });}
}
#[test]#[ignore="isolated equal-content choice inode substitution stays terminal without adoption"]
fn macos_recovery_decision_root_substituted_choice_inode_refuses(){
    recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let value=release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();retire_replace(&f.installation().join(files::release_commit::NAME));let saved=release_forward_decision(&f);assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.witness(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert_eq!(release_forward_decision(&f),saved);
    });
}
#[test]#[ignore="isolated changed quota dependency invalidates an already held authentic choice"]
fn macos_recovery_decision_root_changed_dependency_refuses(){
    recovery_decision_case!(false,2,1,true,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let value=release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();retire_replace(&f.installation().join(dq::CURRENT));assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());meta_healthy=false;
    });
}
#[test]#[ignore="isolated original code or cap loss cannot create a decision observation"]
fn macos_recovery_decision_root_original_guards_precede_capture(){
    for bad_code in [false,true]{recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();if bad_code{ctl.binary_bad.set(true);}else{cap.close();}assert!(release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());healthy=false;pub_healthy=false;meta_healthy=false;ctl.binary_bad.set(false);
    });}
}
#[test]#[ignore="isolated a consumed choice observation cannot be captured again under the same final metadata"]
fn macos_recovery_decision_root_second_capture_refuses(){
    recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let value=release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();assert!(release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());meta_healthy=false;
    });
}
#[test]#[ignore="isolated original cap closure after the choice FD closes refuses while closing every owner"]
fn macos_recovery_decision_root_final_close_guard_refuses(){
    recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let baseline=parent_jobs_fds(&f);let value=release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let fired=Cell::new(false);let guard=||->Result<()>{if parent_jobs_fds(&f)==baseline&&!fired.replace(true){cap.close();}Ok(())};assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&guard).is_err());assert!(fired.get());healthy=false;pub_healthy=false;meta_healthy=false;
    });
}
#[test]#[ignore="isolated the last metadata caller callback cannot replace the checked choice"]
fn macos_recovery_decision_root_last_callback_cannot_replace_choice(){
    recovery_decision_case!(false,1,0,false,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let value=release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();let count=Cell::new(0);value.check(&code,&|uid|Ok(review_identity(uid)),&||{count.set(count.get()+1);Ok(())}).unwrap();let limit=count.get();count.set(0);let changed=Cell::new(false);let guard=||->Result<()>{count.set(count.get()+1);if count.get()==limit{retire_replace(&f.installation().join(files::release_commit::NAME));changed.set(true);}Ok(())};assert!(value.check(&code,&|uid|Ok(review_identity(uid)),&guard).is_err());assert!(changed.get());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());
    });
}
#[test]#[ignore="isolated published selector or global coordinator substitution invalidates a held decision/publication observation"]
fn macos_recovery_decision_root_substituted_published_objects_refuse(){
    for head in [false,true]{recovery_decision_case!(false,2,1,true,|f,i,code,cap,ctl,metadata,expected,before,healthy,pub_healthy,meta_healthy|{
        let metadata=metadata.as_ref().unwrap();let value=release_parent::recovery_metadata::Decided::open(metadata,&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).unwrap();retire_replace(&if head{f.installation().join(ng::CURRENT)}else{launchd_path(&f).join(crate::proxy::service_jobs::CoordinatorJob::names().1)});assert!(value.publication_witness(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());assert!(value.close(&mut code,&|uid|Ok(review_identity(uid)),&||Ok(())).is_err());meta_healthy=false;
    });}
}
#[test]#[ignore="isolated historical context digest depends on explicit predecessor bytes rather than the immutable first-install origin"]
fn macos_recovery_decision_root_explicit_predecessor_context_data(){
    let(f,i,runtime,_)=recovery_final_fixture(false,1);let a=network_lifecycle::historical_context_digest(&i,[9;32],b"historical-runtime-a").unwrap();let b=network_lifecycle::historical_context_digest(&i,[8;32],b"historical-runtime-a").unwrap();let c=network_lifecycle::historical_context_digest(&i,[9;32],b"historical-runtime-b").unwrap();assert_ne!(a,b);assert_ne!(a,c);assert_ne!(a,network_lifecycle::Context::capture_origin(&i).unwrap().digest());assert!(network_lifecycle::historical_context_digest(&i,i.runtime_binding.release_commitment(),b"x").is_err());assert!(network_lifecycle::historical_context_digest(&i,[9;32],b"").is_err());runtime.close(&i,&||Ok(())).unwrap();i.finish().unwrap();assert!(f.source().is_err());
}

#[test]
#[ignore = "isolated installed recovery reads under the service UID and fresh administrative locks"]
fn macos_recovery_decision_root_installed_reports_and_partial_preservation() {
    use crate::proxy::install_operation::Inspection;
    for (stage, scenario, expected) in [
        (0, "intact", Some(Inspection::Decision)),
        (1, "intact", Some(Inspection::Published)),
        (2, "intact", None),
        (0, "no-decision", Some(Inspection::Service)),
        (0, "staged", None),
        (1, "provider-present", None),
        (0, "changed", None),
    ] {
        let (f, i, runtime, _) = recovery_decision_fixture_with(false, 2, stage, || BootstrapBudget::complete().unwrap());
        let decision_path = f.installation().join(files::release_commit::NAME);
        match scenario {
            "no-decision" => fs::remove_file(&decision_path).unwrap(),
            "staged" => fs::write(f.installation().join(files::release_commit::STAGE), b"partial").unwrap(),
            "changed" => fs::write(&decision_path, b"invalid").unwrap(),
            _ => (),
        }
        let before = commit_snapshot(&f);
        let decision_before = fs::read(&decision_path).ok();
        let cap = recovery_service_cap();
        let ctl = ParentCodeControl::default();
        let mut code = release_parent::code::Recovered::open(&runtime, &i,
            |_| Ok(ParentCodeObservation::open(&f, ctl.clone())), &|| Ok(())).unwrap();
        let users = |uid| Ok(review_identity(uid));
        let mut launcher = RecoveryServiceLauncher::new(&f, "nonce-release-no-tls");
        let retire_checks = Cell::new(0);
        let result = release_staging::inspect_updated_catalog(&mut code, &users, &|| Ok(()), |catalog, code| {
            let mut ready = release_parent::recovery_metadata::Ready::open(catalog, code, &cap, |_| Ok(vec![]),
                || Ok((ACCOUNT, MACHINE.into())), &mut launcher, &users, &|| Ok(()))?;
            let result = release_staging::inspect_service_state(&mut ready, code, &users, false, &|| Ok(launchd_directory(&f)), &|| {
                retire_checks.set(retire_checks.get() + 1);
                if scenario == "provider-present" { Err(refused()) } else { Ok(()) }
            }, &|| Ok(()), &mut None);
            let closed = ready.close(code, &users, &|| Ok(()));
            let report = result?; closed?; Ok(report)
        });
        if let Err(error) = &result { eprintln!("installed stage={stage}, scenario={scenario}, service reads={}, retirement checks={}, remaining={:?}: {error}", launcher.calls, retire_checks.get(), i.operation().remaining()); }
        assert_eq!(result.ok(), expected, "stage {stage} {scenario}");
        assert_eq!(launcher.calls, 1);
        assert_eq!(retire_checks.get(), usize::from(scenario == "provider-present" || scenario == "intact" && stage < 2));
        let closed = code.close(&|| Ok(())); if expected.is_some() { closed.unwrap(); }
        parent_code_closed(&ctl);
        let closed = runtime.close(&i, &|| Ok(())); if expected.is_some() { closed.unwrap(); }
        i.finish().unwrap(); cap.close();
        runtime_swap_unchanged(&before);
        assert_eq!(fs::read(&decision_path).ok(), decision_before);
        assert!(!application_activation_clear(f.path()));
    }
}

fn recovery_head_case(mode: u8, scenario: &str) {
    use crate::proxy::install_operation::Inspection;
    use files::network_generation::{CURRENT, CURRENT_STAGE};
    let (f, i, runtime, _) = recovery_decision_fixture_retirement(false, mode, 2, || BootstrapBudget::complete().unwrap(), |f, old| {
        if scenario == "lost-ack" { retire_previous_for_activation(f, old); }
    });
    let read = |p: &std::path::Path| (fs::metadata(p).unwrap().ino(), fs::read(p).unwrap());
    let root = f.installation();
    let pending = root.join(CURRENT_STAGE);
    let selected = root.join(CURRENT);
    let original = read(&pending);
    let quota = root.join(dq::CURRENT);
    let marker = root.join(dq::MARKER);
    let quota_before = (read(&quota), read(&marker));
    let decision = root.join(files::release_commit::NAME);
    let fence = f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION);
    let before = (read(&decision), read(&fence));
    let guard = || {
        if scenario=="lost-ack" && selected.exists() && !pending.exists() { Err(refused()) } else { Ok(()) }
    };
    let result = recovery_head_run(&f,&i,&runtime,&guard,&|| {
        match scenario {
            "occupied" => fs::write(&selected,b"foreign destination")?,
            "substitute" => retire_replace(&pending),
            "frozen" => {
                let head:serde_json::Value=serde_json::from_slice(&original.1)?;
                let id=head["generation"]["id"].as_str().ok_or_else(refused)?;
                fs::write(root.join(files::network_generation::STORE).join(id).join(files::coordinator_freeze::FENCE),b"foreign retirement")?;
            }
            "live" => return Err(refused()),
            _ => (),
        }
        Ok(())
    });
    if scenario=="finish" || scenario=="lost-ack" {
        if scenario=="finish" { assert_eq!(result.unwrap(),Inspection::Published); } else { assert!(result.is_err()); }
        assert!(!pending.exists());assert_eq!(read(&selected),original);
        let proof=files::network_generation::VerifiedSelection::open(&i.installation).unwrap();
        assert!(proof.selection_witness().is_some());proof.close().unwrap();
    } else {
        assert!(result.is_err());
        if scenario=="substitute"{assert_ne!(read(&pending).0,original.0);}else{assert_eq!(read(&pending),original);}
        if scenario=="occupied"{assert_eq!(fs::read(&selected).unwrap(),b"foreign destination");}else{assert!(!selected.exists());}
    }
    assert_eq!((read(&quota),read(&marker)),quota_before);
    assert_eq!((read(&decision),read(&fence)),before);
    let closed=runtime.close(&i,&|| Ok(()));if scenario=="finish"{closed.unwrap();}
    i.finish().unwrap();assert!(!application_activation_clear(f.path()));
    if scenario=="lost-ack" {
        let next = recovery_runtime_load(&f,BootstrapBudget::complete().unwrap()).unwrap();
        let runtime = runtime::RecoveryRuntime::capture(&next,&|| Ok(())).unwrap();
        assert_eq!(recovery_head_run(&f,&next,&runtime,&|| Ok(()),&|| Ok(())).unwrap(),Inspection::Published);
        runtime.close(&next,&|| Ok(())).unwrap();next.finish().unwrap();
        assert_eq!(read(&selected),original);assert_eq!((read(&quota),read(&marker)),quota_before);
        assert_eq!((read(&decision),read(&fence)),before);
    }
}

#[test]
#[ignore="isolated installed recovery of the durable choice before the generation request"]
fn macos_recovery_root_starts_decided_generation() {
    use crate::proxy::{install_operation::Inspection, service_jobs::CoordinatorJob};
    use files::network_generation::{VerifiedSelection, REQUEST};
    for mode in [1, 2, 4] {
        let (f, i, runtime, _) = recovery_decision_fixture_with(false, mode, 0, || BootstrapBudget::complete().unwrap());
        let root = f.installation();
        let read = |name: &str| { let path = root.join(name); (fs::metadata(&path).unwrap().ino(), fs::read(path).unwrap()) };
        let decision = read(files::release_commit::NAME);
        let quota = root.join(dq::CURRENT).exists().then(|| read(dq::CURRENT));
        assert!(!root.join(REQUEST).exists());
        assert_eq!(recovery_head_run(&f, &i, &runtime, &|| Ok(()), &|| Ok(())).unwrap(), Inspection::Published);
        let selected = VerifiedSelection::open(&i.installation).unwrap();
        assert!(selected.selection_witness().is_some());
        selected.close().unwrap();
        assert!(launchd_path(&f).join(CoordinatorJob::names().1).exists());
        assert_eq!(read(files::release_commit::NAME), decision);
        if let Some(quota) = quota { assert_eq!(read(dq::CURRENT), quota); }
        assert!(!root.join(REQUEST).exists() && !application_activation_clear(f.path()));
        runtime.close(&i, &|| Ok(())).unwrap();
        i.finish().unwrap();
    }
}

#[test]
#[ignore="isolated retirement refusal before creating a generation request"]
fn macos_recovery_root_decision_waits_for_retirement() {
    use files::network_generation::{REQUEST, STORE};
    let (f, i, runtime, _) = recovery_decision_fixture_with(false, 4, 0, || BootstrapBudget::complete().unwrap());
    let root = f.installation();
    let decision = fs::read(root.join(files::release_commit::NAME)).unwrap();
    let result = recovery_head_run(&f, &i, &runtime, &|| Ok(()), &|| Err(refused()));
    assert!(result.is_err());
    for name in [REQUEST, STORE, dq::MARKER, dq::CURRENT] { assert!(!root.join(name).exists()); }
    assert_eq!(fs::read(root.join(files::release_commit::NAME)).unwrap(), decision);
    assert!(!application_activation_clear(f.path()));
    let _ = runtime.close(&i, &|| Ok(()));
    i.finish().unwrap();
}

#[test]
#[ignore="isolated preexisting generation request at the retirement boundary"]
fn macos_recovery_root_decision_preserves_foreign_request() {
    use files::network_generation::{REQUEST, STORE};
    let (f, i, runtime, _) = recovery_decision_fixture_with(false, 4, 0, || BootstrapBudget::complete().unwrap());
    let root = f.installation();
    let result = recovery_head_run(&f, &i, &runtime, &|| Ok(()), &|| {
        fs::write(root.join(REQUEST), b"foreign request")?;
        Ok(())
    });
    assert!(result.is_err());
    assert_eq!(fs::read(root.join(REQUEST)).unwrap(), b"foreign request");
    assert!(!root.join(STORE).exists() && !root.join(dq::MARKER).exists());
    assert!(!application_activation_clear(f.path()));
    let _ = runtime.close(&i, &|| Ok(()));
    i.finish().unwrap();
}

#[test]
#[ignore="isolated restart from a durable request before and after mkdir"]
fn macos_recovery_root_finishes_original_generation_request() {
    use crate::proxy::install_operation::Inspection;
    use files::network_generation::{REQUEST, STORE};
    for (mode, stage) in [(2,14), (4,14), (2,15), (4,15)] {
        let (f, i, runtime, _) = recovery_decision_fixture_with(false, mode, stage, || BootstrapBudget::complete().unwrap());
        let root = f.installation();
        let path = root.join(REQUEST);
        let request = fs::read(&path).unwrap();
        let inode = fs::metadata(&path).unwrap().ino();
        let data: serde_json::Value = serde_json::from_slice(&request).unwrap();
        let scope = root.join(STORE).join(data["plan"]["id"].as_str().unwrap());
        let original_dir = fs::metadata(&scope).ok().map(|m| m.ino());
        assert_eq!(original_dir.is_some(), stage == 15);
        assert_eq!(recovery_head_run(&f,&i,&runtime,&|| Ok(()),&|| Ok(())).unwrap(),Inspection::Published);
        if let Some(inode) = original_dir { assert_eq!(fs::metadata(&scope).unwrap().ino(), inode); }
        assert_eq!(fs::read(scope.join(REQUEST)).unwrap(),request);
        assert_eq!(fs::metadata(scope.join(REQUEST)).unwrap().ino(),inode);
        assert!(!path.exists() && !application_activation_clear(f.path()));
        runtime.close(&i,&|| Ok(())).unwrap();
        i.finish().unwrap();
    }
}

#[test]
#[ignore="isolated incomplete directory, replaced request or quota anchor out of order"]
fn macos_recovery_root_refuses_ambiguous_generation_start() {
    use files::network_generation::{INTENT, REQUEST, STORE};
    for event in ["foreign", "changed-directory", "directory-permissions", "replaced", "quota"] {
        let stage = if matches!(event, "replaced" | "quota") { 14 } else { 15 };
        let (f, i, runtime, _) = recovery_decision_fixture_with(false, 4, stage, || BootstrapBudget::complete().unwrap());
        let root = f.installation();
        let path = root.join(REQUEST);
        let request = fs::read(&path).unwrap();
        let data: serde_json::Value = serde_json::from_slice(&request).unwrap();
        let scope = root.join(STORE).join(data["plan"]["id"].as_str().unwrap());
        if event == "foreign" { fs::write(scope.join("foreign"), b"keep").unwrap(); }
        if event == "directory-permissions" { fs::set_permissions(&scope, fs::Permissions::from_mode(0o755)).unwrap(); }
        if event == "quota" { fs::write(root.join("network-quota.intent.json"),b"out of order").unwrap(); }
        let calls = Cell::new(0);
        let result = recovery_head_run(&f,&i,&runtime,&|| Ok(()),&|| {
            calls.set(calls.get()+1);
            if event == "replaced" { retire_replace(&path); }
            if event == "changed-directory" {
                fs::rename(&scope, root.join("original-generation"))?;
                fs::create_dir(&scope)?;
                fs::set_permissions(&scope, fs::Permissions::from_mode(0o700))?;
            }
            Ok(())
        });
        assert!(result.is_err());
        assert_eq!(calls.get(),usize::from(matches!(event, "replaced" | "changed-directory")));
        assert_eq!(fs::read(&path).unwrap(),request);
        assert_eq!(scope.exists(),stage == 15);
        if event == "foreign" { assert_eq!(fs::read(scope.join("foreign")).unwrap(), b"keep"); }
        if event == "changed-directory" { assert!(!root.join("original-generation").join(INTENT).exists()); }
        assert!(!scope.join(INTENT).exists() && !root.join(dq::MARKER).exists());
        assert!(!application_activation_clear(f.path()));
        let _ = runtime.close(&i,&|| Ok(()));
        i.finish().unwrap();
    }
}

fn recovery_planned_case(stage:u8,mode:u8,interrupt:&str) {
    use crate::proxy::{install_operation::Inspection,service_jobs::CoordinatorJob};
    use files::network_generation::{CURRENT,PREPARED,REQUEST,STORE};
    let (f,i,runtime,_) = recovery_decision_fixture_with(false,mode,stage,||BootstrapBudget::complete().unwrap());
    let root=f.installation();
    let read=|p:&std::path::Path| (fs::metadata(p).unwrap().ino(),fs::read(p).unwrap());
    let request=read(&root.join(REQUEST));
    let data:serde_json::Value=serde_json::from_slice(&request.1).unwrap();
    let scope=root.join(STORE).join(data["plan"]["id"].as_str().unwrap());
    let decision=read(&root.join(files::release_commit::NAME));
    let anchor=root.join("network-quota.intent.json");
    let paths=[anchor.clone(),root.join(dq::CURRENT),root.join(dq::MARKER)];
    let before=paths.each_ref().map(|p|p.exists().then(||read(p)));
    let global=launchd_path(&f);
    let (staged,installed)=CoordinatorJob::names();
    let job=global.join(staged);
    let old_job=job.exists().then(||read(&job));
    assert!(!scope.join(PREPARED).exists());
    if mode==4 {
        assert_eq!(before.each_ref().map(Option::is_some),[stage>=10,stage>=11,stage>=12]);
    }
    let count=Cell::new(0);
    let result=recovery_head_run(&f,&i,&runtime,&||Ok(()),&||{
        count.set(count.get()+1);
        match (interrupt,count.get()) {
            ("active",1)=>return Err(refused()),
            ("substitute",1)=>retire_replace(&anchor),
            ("occupied",1)=>fs::write(&job,b"foreign job")?,
            _=>(),
        }
        Ok(())
    });
    if interrupt.is_empty(){
        assert_eq!(result.unwrap(),Inspection::Published);
        assert_eq!(read(&scope.join(REQUEST)),request);
        assert!(root.join(CURRENT).exists() && global.join(installed).exists());
        assert!(!job.exists() && !root.join(REQUEST).exists());
        assert!(paths[1].exists() && paths[2].exists());
        if mode==4{assert!(anchor.exists());}
        let selected=files::network_generation::VerifiedSelection::open(&i.installation).unwrap();selected.close().unwrap();
    }else{
        assert!(result.is_err());assert_eq!(read(&root.join(REQUEST)),request);
        assert!(!global.join(installed).exists() && !scope.join(PREPARED).exists());
        match interrupt {
            "active"=>{assert_eq!(count.get(),1);assert!(!job.exists());},
            "substitute"=>{assert_eq!(count.get(),1);assert!(!paths[1].exists() && !job.exists());},
            "occupied"=>assert_eq!(fs::read(&job).unwrap(),b"foreign job"),
            "unwitnessed"=>{assert_eq!(count.get(),0);assert_eq!(Some(read(&job)),old_job);},
            _=>unreachable!(),
        }
    }
    for (path,original) in paths.iter().zip(before) {
        if let Some(original)=original {
            if path==&anchor && interrupt=="substitute"{assert_ne!(read(path).0,original.0);}else{assert_eq!(read(path),original);}
        }else if !interrupt.is_empty(){assert!(!path.exists());}
    }
    assert_eq!(read(&root.join(files::release_commit::NAME)),decision);
    assert!(!application_activation_clear(f.path()));
    let close=runtime.close(&i,&||Ok(()));if interrupt.is_empty(){close.unwrap();}
    i.finish().unwrap();
}
#[test]
#[ignore="isolated decided release with a retained existing or newly initialized quota"]
fn macos_recovery_root_planned_job_preserves_quota() {
    recovery_planned_case(9,2,""); recovery_planned_case(12,4,"");
}
#[test]
#[ignore="isolated completion from an empty or partially durable dedicated quota"]
fn macos_recovery_root_planned_job_completes_initial_quota() {
    for stage in [9,10,11]{recovery_planned_case(stage,4,"");}
}
#[test]
#[ignore="isolated admission and retained partial quota identity"]
fn macos_recovery_root_planned_job_requires_retirement_and_original_quota() {
    recovery_planned_case(9,4,"active"); recovery_planned_case(10,4,"substitute");
}
#[test]
#[ignore="isolated collision and ambiguous job without preparation witness"]
fn macos_recovery_root_planned_job_refuses_occupied_and_unwitnessed_jobs() {
    recovery_planned_case(12,4,"occupied"); recovery_planned_case(13,2,"unwitnessed");
}

#[test]
#[ignore="isolated malformed initial ledger or missing original quota anchor"]
fn macos_recovery_root_planned_job_keeps_invalid_quota_for_reconciliation() {
    for missing_anchor in [false,true] {
        let (f,i,runtime,_) = recovery_decision_fixture_with(false,4,11,||BootstrapBudget::complete().unwrap());
        let root=f.installation();
        let anchor=root.join("network-quota.intent.json");
        let ledger=root.join(dq::CURRENT);
        if missing_anchor {fs::rename(&anchor,root.join("held-anchor")).unwrap();}
        else {fs::write(&ledger,b"invalid ledger").unwrap();}
        let before=(fs::metadata(&ledger).unwrap().ino(),fs::read(&ledger).unwrap());
        let mutating=Cell::new(false);
        let result=recovery_head_run(&f,&i,&runtime,&||Ok(()),&||{mutating.set(true);Ok(())});
        assert!(result.is_err() && !mutating.get());
        assert_eq!((fs::metadata(&ledger).unwrap().ino(),fs::read(&ledger).unwrap()),before);
        assert_eq!(anchor.exists(),!missing_anchor);
        assert!(!root.join(dq::MARKER).exists() && !application_activation_clear(f.path()));
        let names=crate::proxy::service_jobs::CoordinatorJob::names();
        for name in [names.0,names.1]{assert!(!launchd_path(&f).join(name).exists());}
        let _=runtime.close(&i,&||Ok(()));i.finish().unwrap();
    }
}

fn recovery_job_case(stage:u8, mode:u8, interrupt:&str) {
    use crate::proxy::{install_operation::Inspection, service_jobs::CoordinatorJob};
    use files::network_generation::{CURRENT, CURRENT_STAGE, PREPARED, PUBLISHED, REQUEST, STORE};
    let (f,i,runtime,_) = recovery_decision_fixture_with(false,mode,stage,|| BootstrapBudget::complete().unwrap());
    let root = f.installation();
    let read = |p:&std::path::Path| (fs::metadata(p).unwrap().ino(),fs::read(p).unwrap());
    let request = read(&root.join(REQUEST));
    let data:serde_json::Value = serde_json::from_slice(&request.1).unwrap();
    let scope = root.join(STORE).join(data["plan"]["id"].as_str().unwrap());
    let (staged,installed) = CoordinatorJob::names();
    let global = launchd_path(&f);
    let job = read(&global.join(if stage==5 { staged } else { installed }));
    let prepared = read(&scope.join(PREPARED));
    let publication = scope.join(PUBLISHED);
    let published_before = publication.exists().then(|| read(&publication));
    let selected_before = root.join(CURRENT).exists().then(|| read(&root.join(CURRENT)));
    let head = root.join(CURRENT_STAGE);
    let original_head = head.exists().then(|| read(&head));
    let quota = read(&root.join(dq::CURRENT));
    let marker = read(&root.join(dq::MARKER));
    let decision = read(&root.join(files::release_commit::NAME));
    let receipt = scope.join("generation.selection.json");
    assert!(!receipt.exists());
    let attempts = Cell::new(0);
    let result = recovery_head_run(&f,&i,&runtime,&|| Ok(()),&|| {
        attempts.set(attempts.get()+1);
        match (interrupt,attempts.get()) {
            ("occupied-job",1) => fs::write(global.join(installed),b"foreign job")?,
            ("occupied-publication",1) => fs::write(&publication,b"foreign publication")?,
            ("occupied-head",1) => fs::write(&head,b"foreign head")?,
            ("replaced-job",1) => retire_replace(&global.join(staged)),
            ("live-before-receipt",2) => return Err(refused()),
            _ => (),
        }
        Ok(())
    });
    if interrupt.is_empty() {
        assert_eq!(result.unwrap(),Inspection::Published);
        assert_eq!(read(&global.join(installed)),job);
        assert!(!global.join(staged).exists());
        assert_eq!(read(&scope.join(REQUEST)),request);
        assert!(!root.join(REQUEST).exists() && !head.exists() && receipt.exists());
        let selected=files::network_generation::VerifiedSelection::open(&i.installation).unwrap();
        assert!(selected.selection_witness().is_some());selected.close().unwrap();
    } else {
        assert!(result.is_err());
        assert_eq!(read(&root.join(REQUEST)),request);
        assert_eq!(root.join(CURRENT).exists().then(|| read(&root.join(CURRENT))),selected_before);
        assert!(!receipt.exists());
        match interrupt {
            "occupied-job" => {assert_eq!(read(&global.join(staged)),job);assert_eq!(fs::read(global.join(installed)).unwrap(),b"foreign job");},
            "replaced-job" => {assert_ne!(read(&global.join(staged)).0,job.0);assert!(!global.join(installed).exists());},
            "occupied-publication" => assert_eq!(fs::read(&publication).unwrap(),b"foreign publication"),
            "occupied-head" => assert_eq!(fs::read(&head).unwrap(),b"foreign head"),
            "live-before-receipt" => {assert_eq!(attempts.get(),2);assert!(head.exists());},
            "orphan" => {assert_eq!(attempts.get(),0);assert_eq!(Some(read(&head)),original_head);},
            _ => unreachable!(),
        }
    }
    if let Some(before)=published_before {assert_eq!(read(&publication),before);}
    assert_eq!(read(&scope.join(PREPARED)),prepared);
    assert_eq!(read(&root.join(dq::CURRENT)),quota);
    assert_eq!(read(&root.join(dq::MARKER)),marker);
    assert_eq!(read(&root.join(files::release_commit::NAME)),decision);
    assert!(!application_activation_clear(f.path()));
    let closed=runtime.close(&i,&||Ok(()));if interrupt.is_empty(){closed.unwrap();}
    i.finish().unwrap();
}
#[test]
#[ignore="isolated installed recovery of a prepared, promoted or published coordinator job"]
fn macos_recovery_root_finishes_prepared_jobs() {
    for (stage,mode) in [(5,2),(6,4),(7,1)] { recovery_job_case(stage,mode,""); }
}
#[test]
#[ignore="isolated exclusive job, publication and selector creation"]
fn macos_recovery_root_keeps_occupied_job_and_selector_names() {
    for (stage,case) in [(5,"occupied-job"),(6,"occupied-publication"),(7,"occupied-head")] { recovery_job_case(stage,1,case); }
}
#[test]
#[ignore="isolated refusal of a substituted staged job"]
fn macos_recovery_root_refuses_changed_prepared_job() { recovery_job_case(5,2,"replaced-job"); }
#[test]
#[ignore="isolated retirement before the receipt and refusal of an unwitnessed selector"]
fn macos_recovery_root_keeps_unreceipted_selector_for_explicit_repair() {
    recovery_job_case(7,2,"live-before-receipt"); recovery_job_case(8,2,"orphan");
}

fn recovery_archive_case(mode:u8,stage:u8,stop_at:Option<usize>,occupy:bool) {
    use crate::proxy::install_operation::Inspection;
    use files::network_generation::{CURRENT, CURRENT_STAGE, REQUEST, STORE};
    let (f,i,runtime,_) = recovery_decision_fixture_with(false,mode,stage,||BootstrapBudget::complete().unwrap());
    let root=f.installation();
    let read=|p:&std::path::Path| (fs::metadata(p).unwrap().ino(),fs::read(p).unwrap());
    let generation=|head:&[u8]| {
        let value:serde_json::Value=serde_json::from_slice(head).unwrap();
        root.join(STORE).join(value["generation"]["id"].as_str().unwrap())
    };
    let staged=read(&root.join(CURRENT_STAGE));
    let next=generation(&staged.1);
    let request=read(&if stage==3{root.join(REQUEST)}else{next.join(REQUEST)});
    let old=root.join(CURRENT).exists().then(|| read(&root.join(CURRENT)));
    assert_eq!(old.is_some(),mode==2);
    let quota=read(&root.join(dq::CURRENT));
    let decision=read(&root.join(files::release_commit::NAME));
    let attempts=Cell::new(0);
    let result=recovery_head_run(&f,&i,&runtime,&||Ok(()),&||{
        attempts.set(attempts.get()+1);
        if stop_at!=Some(attempts.get()){return Ok(());}
        if !occupy{return Err(refused());}
        let destination = if attempts.get()==1 { next.join(REQUEST) }
            else { generation(&old.as_ref().unwrap().1).join(CURRENT) };
        fs::write(destination,b"foreign archive")?;
        Ok(())
    });
    if let Some(stop)=stop_at {
        assert!(result.is_err());
        assert_eq!(attempts.get(),stop);
        assert_eq!(read(&root.join(CURRENT_STAGE)),staged);
        let req=if stage==3 && stop==1 {root.join(REQUEST)}else{next.join(REQUEST)};
        assert_eq!(read(&req),request);
        if let Some(before)=&old { assert_eq!(&read(&root.join(CURRENT)),before); }
        if occupy {
            let destination=if stop==1{next.join(REQUEST)}else{generation(&old.as_ref().unwrap().1).join(CURRENT)};
            assert_eq!(fs::read(destination).unwrap(),b"foreign archive");
        }
    } else {
        assert_eq!(result.unwrap(),Inspection::Published);
        assert_eq!(read(&root.join(CURRENT)),staged);
        assert_eq!(read(&next.join(REQUEST)),request);
        assert!(!root.join(CURRENT_STAGE).exists() && !root.join(REQUEST).exists());
        if let Some(before)=old { assert_eq!(read(&generation(&before.1).join(CURRENT)),before); }
    }
    assert_eq!(read(&root.join(dq::CURRENT)),quota);
    assert_eq!(read(&root.join(files::release_commit::NAME)),decision);
    assert!(!application_activation_clear(f.path()));
    let closed=runtime.close(&i,&||Ok(()));if stop_at.is_none(){closed.unwrap();}
    i.finish().unwrap();
}
#[test]
#[ignore="isolated durable release decision before request archival"]
fn macos_recovery_root_archives_request_and_predecessor() {
    for mode in [1,2,4]{recovery_archive_case(mode,3,None,false);}
}
#[test]
#[ignore="isolated durable request before predecessor archival"]
fn macos_recovery_root_archives_remaining_predecessor() { recovery_archive_case(2,4,None,false); }
#[test]
#[ignore="isolated native retirement refusal at both archive boundaries"]
fn macos_recovery_root_refuses_live_provider_before_archival() {
    for stop in [1,2]{recovery_archive_case(2,3,Some(stop),false);}
}

#[test]
#[ignore="isolated exclusive archives retain the original and refuse an occupied destination"]
fn macos_recovery_root_preserves_occupied_archives() {
    for stop in [1,2]{recovery_archive_case(2,3,Some(stop),true);}
}

fn retire_previous_for_activation(f: &Fixture, old: &Identity) {
    use crate::proxy::service_launchd;
    let global = launchd_directory(f);
    let manager = RetireManager::new();
    retirement::perform_retained(old, &global, old.operation(), || Ok((ACCOUNT, MACHINE.into())), &manager).unwrap();
    let intent = old.installation.record_exact("service-launchd.intent.json", 4096, 0o600).unwrap();
    let receipt = old.public.record_exact(service_launchd::RECEIPT, 4096, 0o644).unwrap();
    let archive = retirement::Completed::capture(old, [intent.witness(), receipt.witness()]).unwrap();
    let request = files::provider_retirement::publish(&old.public, &archive, manager.boot.get(), || old.check(), &|| old.operation().check()).unwrap();
    request.close().unwrap(); archive.close().unwrap();
    receipt.close().unwrap(); intent.close().unwrap(); global.close().unwrap();
}

#[test]
#[ignore = "isolated committed releases retain the predecessor's actual retirement records before activation"]
fn macos_recovery_root_retains_published_activation_intent() {
    use crate::proxy::{install_operation::Inspection, service_launchd};
    let (f, identity, runtime, (decision, published)) = recovery_decision_fixture_retirement(
        false, 2, 1, || BootstrapBudget::complete().unwrap(), retire_previous_for_activation,
    );
    let path = f.installation().join(files::release_origin::ACTIVATION);
    let pending = f.installation().join(files::release_origin::ACTIVATION_STAGE);
    let markers = [service_launchd::RETIREMENT, service_launchd::PROVIDER_RETIREMENT, service_launchd::RELEASE_MUTATION]
        .map(|name| { let path = f.path().join(name); (path.clone(), fs::metadata(&path).unwrap().ino(), fs::read(path).unwrap()) });
    assert!(recovery_head_run(&f, &identity, &runtime, &|| Ok(()), &|| Err(refused())).is_err());
    assert!(!path.exists() && !pending.exists());
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();
    let identity = recovery_runtime_load(&f, BootstrapBudget::complete().unwrap()).unwrap();
    let runtime = runtime::RecoveryRuntime::capture(&identity, &|| Ok(())).unwrap();
    let stop_at_checkpoint = || if path.exists() { Err(refused()) } else { Ok(()) };
    assert!(recovery_head_run(&f, &identity, &runtime, &|| Ok(()), &stop_at_checkpoint).is_err());
    let bytes = fs::read(&path).unwrap();
    let meta = fs::metadata(&path).unwrap();
    let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    let archive = f.installation().join(parsed["operation"].as_str().unwrap());
    assert_eq!(fs::metadata(&archive).unwrap().ino(), parsed["archive"]["inode"].as_u64().unwrap());
    let ack_name = "service-retire-maintenance.accepted.json";
    let original_ack = fs::metadata(f.installation().join(ack_name)).unwrap().ino();
    assert_eq!(fs::read_dir(&archive).unwrap().count(), 0);
    assert_eq!(parsed["decision"], serde_json::to_value(decision).unwrap());
    assert_eq!(parsed["publication"], serde_json::to_value(published.unwrap()).unwrap());
    assert_eq!(parsed["service_records"].as_array().unwrap().len(), 6);
    assert_eq!((meta.uid(), meta.gid(), meta.mode() & 0o7777), (0, 0, 0o600));
    // Model interruption just before exclusive rename. Reopen all owners before retry.
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();
    fs::rename(&path, &pending).unwrap();
    let identity = recovery_runtime_load(&f, BootstrapBudget::complete().unwrap()).unwrap();
    let runtime = runtime::RecoveryRuntime::capture(&identity, &|| Ok(())).unwrap();
    let stop_after_three = || if archive.join(ack_name).exists() { Err(refused()) } else { Ok(()) };
    assert!(recovery_head_run(&f, &identity, &runtime, &|| Ok(()), &stop_after_three).is_err());
    assert_eq!(fs::read_dir(&archive).unwrap().count(), 3);
    assert_eq!(fs::metadata(archive.join(ack_name)).unwrap().ino(), original_ack);
    assert!(!f.installation().join(ack_name).exists());
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();
    let identity = recovery_runtime_load(&f, BootstrapBudget::complete().unwrap()).unwrap();
    let runtime = runtime::RecoveryRuntime::capture(&identity, &|| Ok(())).unwrap();
    // A fresh administrative owner must finish the first public move only
    // after the service reader has closed its observation of the old names.
    let stop_after_service = || if archive.join(service_launchd::RETIREMENT).exists() { Err(refused()) } else { Ok(()) };
    assert!(recovery_head_run(&f, &identity, &runtime, &|| Ok(()), &stop_after_service).is_err());
    assert_eq!(fs::read_dir(&archive).unwrap().count(), 7);
    assert!(!markers[0].0.exists());
    assert!(markers[1].0.exists() && markers[2].0.exists());
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();
    let identity = recovery_runtime_load(&f, BootstrapBudget::complete().unwrap()).unwrap();
    let runtime = runtime::RecoveryRuntime::capture(&identity, &|| Ok(())).unwrap();
    assert_eq!(recovery_head_run(&f, &identity, &runtime, &|| Ok(()), &|| Ok(())).unwrap(), Inspection::Published);
    assert_eq!(fs::read_dir(&archive).unwrap().count(), 8);
    assert_eq!(fs::metadata(&path).unwrap().ino(), meta.ino());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    assert!(!pending.exists());
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();
    // A late observer can change a job acknowledgement after the existing
    // checkpoint was accepted. Recheck the held records before returning.
    let ack = archive.join(ack_name);
    let observations = Cell::new(0);
    let changed = Cell::new(false);
    let retired = || { observations.set(observations.get() + 1); Ok(()) };
    let guard = || {
        if observations.get() == 2 && !changed.replace(true) {
            fs::write(&ack, b"{}")?;
        }
        Ok(())
    };
    let identity = recovery_runtime_load(&f, BootstrapBudget::complete().unwrap()).unwrap();
    let runtime = runtime::RecoveryRuntime::capture(&identity, &|| Ok(())).unwrap();
    assert!(recovery_head_run(&f, &identity, &runtime, &guard, &retired).is_err());
    assert!(changed.get());
    assert_eq!(fs::read(&path).unwrap(), bytes);
    for (old_path, inode, bytes) in &markers[..2] {
        let archived = archive.join(old_path.file_name().unwrap());
        assert!(!old_path.exists());
        assert_eq!(fs::metadata(&archived).unwrap().ino(), *inode);
        assert_eq!(&fs::read(archived).unwrap(), bytes);
    }
    runtime_swap_unchanged(&markers[2..]);
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();
}

#[test]
#[ignore = "isolated service observations use fresh snapshots while the committed release fence remains present"]
fn macos_recovery_root_reads_the_committed_choice_across_public_retirement_moves() {
    use crate::proxy::{install_operation::Inspection, service_launchd};
    let (f, initial, runtime, _) = recovery_decision_fixture_retirement(
        false, 2, 1, || BootstrapBudget::complete().unwrap(), retire_previous_for_activation,
    );
    runtime.close(&initial, &|| Ok(())).unwrap(); initial.finish().unwrap();
    let archive = f.installation().join("public-retirement-fixture");
    fs::create_dir(&archive).unwrap();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).unwrap();
    let fence = f.path().join(service_launchd::RELEASE_MUTATION);
    let commit = f.installation().join(files::release_commit::NAME);
    let originals = [fence, commit].map(|p| (p.clone(), fs::metadata(&p).unwrap().ino(), fs::read(p).unwrap()));
    let public = RootDirectory::fixture(f.path(), false).unwrap();
    for name in [service_launchd::RETIREMENT, service_launchd::PROVIDER_RETIREMENT] {
        let from = f.path().join(name);
        let held = fs::metadata(&from).unwrap().ino();
        let before = crate::proxy::service_release_read::Snapshot::capture(public.directory()).unwrap();
        fs::rename(&from, archive.join(name)).unwrap();
        assert_eq!(fs::metadata(archive.join(name)).unwrap().ino(), held);
        assert!(before.check(public.directory()).is_err());
        let identity = recovery_runtime_load(&f, BootstrapBudget::complete().unwrap()).unwrap();
        let runtime = runtime::RecoveryRuntime::capture(&identity, &|| Ok(())).unwrap();
        let report = recovery_head_observe(&f, &identity, &runtime, false, &|| Ok(()), &|| Ok(())).unwrap();
        assert_eq!(report, Inspection::Published);
        runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();
        runtime_swap_unchanged(&originals);
        assert!(!application_activation_clear(f.path()));
    }
    public.close().unwrap();
}

fn recovery_head_run(f:&Fixture,i:&Identity,runtime:&runtime::RecoveryRuntime,guard:&impl Fn()->Result<()>,retired:&impl Fn()->Result<()>) -> Result<crate::proxy::install_operation::Inspection> {
    recovery_head_observe(f, i, runtime, true, guard, retired)
}

fn recovery_head_observe(f:&Fixture,i:&Identity,runtime:&runtime::RecoveryRuntime,reconcile:bool,guard:&impl Fn()->Result<()>,retired:&impl Fn()->Result<()>) -> Result<crate::proxy::install_operation::Inspection> {
    let cap = recovery_service_cap();
    let mut terminal = None;
    let result = recovery_head_locked(f, i, runtime, reconcile, guard, retired, &cap, &mut terminal);
    cap.close();
    if let Some(fence) = terminal {
        fence.markers.close()?;
        return Err(refused()); // The caller of this helper still owns the runtime read.
    }
    result
}

fn recovery_head_locked(f: &Fixture, i: &Identity, runtime: &runtime::RecoveryRuntime, reconcile: bool,
    guard: &impl Fn() -> Result<()>, retired: &impl Fn() -> Result<()>, cap: &crate::proxy::clock::Cap,
    terminal: &mut Option<retirement::ActivationFence>) -> Result<crate::proxy::install_operation::Inspection> {
    let ctl=ParentCodeControl::default();let users=|uid| Ok(review_identity(uid));
    let mut code=release_parent::code::Recovered::open(runtime,i,|_| Ok(ParentCodeObservation::open(f,ctl.clone())),guard)?;
    let mut launcher=RecoveryServiceLauncher::new(f,"nonce-release-no-tls");
    let result=release_staging::inspect_updated_catalog(&mut code,&users,guard,|catalog,code| {
        let mut ready=release_parent::recovery_metadata::Ready::open(catalog,code,cap,|_|Ok(vec![]),
            ||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&users,guard)?;
        let mut movement = None;
        let report=release_staging::inspect_service_state(&mut ready,code,&users,reconcile,&||Ok(launchd_directory(f)),retired,guard,&mut movement);
        ready.finish_reconciliation(code, &users, report, movement, terminal, retired, guard, guard)
    });
    let closed=code.close(guard);assert_eq!(launcher.calls,1);parent_code_closed(&ctl);
    result.and_then(|report| { closed?; Ok(report) })
}
#[test]
#[ignore="isolated fresh invocation after losing the acknowledgement of the committed rename"]
fn macos_recovery_head_root_retries_lost_acknowledgement() { recovery_head_case(4,"lost-ack"); }
#[test]
#[ignore="isolated installed selector recovery keeps initial and existing quota and the selector inode"]
fn macos_recovery_head_root_promotes_receipted_selector() {
    for mode in [1,2,4] { recovery_head_case(mode,"finish"); }
}
#[test]
#[ignore="isolated selector recovery refuses mismatched current evidence before exclusive rename"]
fn macos_recovery_head_root_refuses_changed_objects_or_live_provider() {
    for scenario in ["occupied","substitute","frozen","live"] { recovery_head_case(2,scenario); }
}

#[test]
#[ignore = "isolated qualified successor can resume ordinary service startup after the terminal fence move"]
fn macos_recovery_root_starts_the_committed_successor_services() {
    use crate::proxy::service_launchd;
    let (f, identity, runtime, _) = recovery_decision_fixture_retirement(false, 2, 1,
        || BootstrapBudget::complete().unwrap(), retire_previous_for_activation);
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();

    // Isolate startup from its preceding release transaction. The installed
    // writer is responsible for authorizing and retaining these exact files.
    let archive = f.installation().join("completed-release-fixture");
    fs::create_dir(&archive).unwrap();
    fs::set_permissions(&archive, fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["service-retirement.intent.json", "service-retire-maintenance.intent.json",
        "service-retire-maintenance.accepted.json", "service-retire-agent.intent.json",
        "service-retire-agent.accepted.json", "service-retirement.accepted.json"] {
        fs::rename(f.installation().join(name), archive.join(name)).unwrap();
    }
    for name in [service_launchd::RETIREMENT, service_launchd::PROVIDER_RETIREMENT, service_launchd::RELEASE_MUTATION] {
        fs::rename(f.path().join(name), archive.join(name)).unwrap();
    }
    let manager = StartManager::new(&f);
    let source = f.source().expect("committed successor must reopen the enrolled source");
    let evidence = preparation::PreparedEvidence::capture_for_start(&source).expect("successor preparation must match its startup receipts");
    evidence.close().unwrap(); source.finish().unwrap();
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).expect("normal startup of committed successor");
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert!(manager.probes.get() > 0);
    assert!(manager.healthy.get());
}

#[test]
#[ignore = "isolated terminal update releases the original fence and resumes enrolled startup"]
fn macos_recovery_root_releases_fence_and_restarts_the_enrolled_successor() {
    use crate::proxy::{install_operation::Inspection, service_launchd};
    let (f, identity, runtime, _) = recovery_decision_fixture_retirement(false, 2, 1,
        || BootstrapBudget::complete().unwrap(), retire_previous_for_activation);
    let fence_path = f.path().join(service_launchd::RELEASE_MUTATION);
    let inode = fs::metadata(&fence_path).unwrap().ino();
    let enrollment = f.registration().join("state.bin");
    let state = (fs::metadata(&enrollment).unwrap().ino(), fs::read(&enrollment).unwrap());
    assert_eq!(recovery_head_run(&f, &identity, &runtime, &|| Ok(()), &|| Ok(())).unwrap(), Inspection::Published);
    assert!(fence_path.is_file());
    runtime.close(&identity, &|| Ok(())).unwrap(); identity.finish().unwrap();

    let identity = recovery_runtime_load(&f, BootstrapBudget::complete().unwrap()).unwrap();
    let runtime = runtime::RecoveryRuntime::capture(&identity, &|| Ok(())).unwrap();
    let cap = recovery_service_cap();
    let mut terminal = None;
    let report = recovery_head_locked(&f, &identity, &runtime, true, &|| Ok(()), &|| Ok(()), &cap, &mut terminal);
    runtime.close(&identity, &|| Ok(())).unwrap();
    assert!(terminal.is_some(), "a fresh read of the fenced successor must permit activation");
    release_staging::finish_activation_fence(report, terminal, &identity, &|| Ok(()), &|| Ok(()),
        &|| { cap.remaining()?; identity.operation().check() }).unwrap();
    cap.close(); identity.finish().unwrap();
    assert!(application_activation_clear(f.path()) && !fence_path.exists());

    let cp: serde_json::Value = serde_json::from_slice(&fs::read(f.installation().join(files::release_origin::ACTIVATION)).unwrap()).unwrap();
    let archived = f.installation().join(cp["operation"].as_str().unwrap()).join(service_launchd::RELEASE_MUTATION);
    assert_eq!(fs::metadata(&archived).unwrap().ino(), inode);
    let source = f.source().unwrap();
    let global = launchd_directory(&f);
    let metadata = ".release-binaries-complete.original";
    let metadata_inode = fs::metadata(f.installation().join(metadata)).unwrap().ino();
    let manager = StartManager::new(&f);
    assert!(!retirement::ActivatedRelease::recorded(&source.installation).unwrap());
    let failed = retirement::start_activated(source, global, &|| Ok(()), |source| {
        source.finish()?; Err(refused())
    });
    assert!(failed.is_err());
    assert!(!f.installation().join(files::release_origin::RUNNING).exists());
    retirement::start_activated(f.source().unwrap(), launchd_directory(&f), &|| Ok(()), |source| {
        start_fixture_from(source, &manager, || Ok((ACCOUNT, MACHINE.into())))
    }).expect("enrolled successor service startup");
    let root = RootDirectory::fixture(&f.installation(), true).unwrap();
    assert!(retirement::ActivatedRelease::recorded(&root).unwrap());
    let running = f.installation().join(files::release_origin::RUNNING);
    let bytes = fs::read(&running).unwrap();
    fs::write(&running, b"{}").unwrap();
    assert!(retirement::ActivatedRelease::recorded(&root).is_err());
    fs::write(&running, bytes).unwrap();
    let metadata_archive = f.installation().join("release-metadata-history").join(cp["operation"].as_str().unwrap());
    assert_eq!(fs::metadata(metadata_archive.join(metadata)).unwrap().ino(), metadata_inode);
    assert!(!f.installation().join(metadata).exists());
    start_fixture_run(&manager, || Ok((ACCOUNT, MACHINE.into()))).expect("normal startup with archived predecessor receipts");
    assert!(retirement::ActivatedRelease::supervisor_archive_due(&root).unwrap());
    let bin = f.path().join(".release-bin.original");
    let bin_node = fs::metadata(&bin).unwrap().ino();
    files::inject(files::Fault::ReleaseHistoryThird);
    assert!(retirement::finish_activated(f.source().unwrap(), launchd_directory(&f), &|| Ok(())).is_err());
    let history = f.installation().join("release-transaction-history").join(cp["operation"].as_str().unwrap());
    assert!(history.join("release-mutation.intent.json").is_file());
    assert!(root.has_entry(files::release_commit::NAME).unwrap());
    assert!(root.has_entry(files::release_origin::FINALIZING).unwrap());
    // Restoring identical fence bytes in a different inode must leave the
    // closing transaction at its original prefix on a cold invocation.
    let saved_fence = f.path().join("saved-test-fence");
    fs::rename(&archived, &saved_fence).unwrap();
    fs::copy(&saved_fence, &archived).unwrap();
    assert_ne!(fs::metadata(&archived).unwrap().ino(), inode);
    assert!(retirement::finish_activated(f.source().unwrap(), launchd_directory(&f), &|| Ok(())).is_err());
    assert!(root.has_entry(files::release_commit::NAME).unwrap());
    assert!(root.has_entry(files::release_origin::FINALIZING).unwrap());
    fs::rename(saved_fence, &archived).unwrap();
    retirement::finish_activated(f.source().unwrap(), launchd_directory(&f), &|| Ok(())).expect("cold resume of the terminal archive");
    let archived_bin = f.installation().join("release-code-history").join(cp["operation"].as_str().unwrap()).join(".release-bin.original");
    assert_eq!(fs::metadata(archived_bin).unwrap().ino(), bin_node);
    assert!(!bin.exists());
    assert!(!root.has_entry(files::release_origin::ACTIVATION).unwrap());
    assert!(!root.has_entry(files::release_origin::FINALIZING).unwrap());
    assert!(!retirement::ActivatedRelease::recorded(&root).unwrap());
    assert!(history.join(files::release_origin::FINALIZING).is_file());
    assert!(history.join(files::release_origin::RUNNING).is_file());
    let (parts, second) = release_store_on(&f);
    assert_ne!(second.to_string(), cp["operation"].as_str().unwrap());
    prepare_executable(&f, parts).expect("stage the second signed successor on the migrated enrollment");
    assert!(executable_paths(&f, second).1.is_file());
    root.close().unwrap();
    assert_eq!(*manager.calls.borrow(), StartJob::ALL);
    assert_eq!((fs::metadata(&enrollment).unwrap().ino(), fs::read(&enrollment).unwrap()), state);
}
