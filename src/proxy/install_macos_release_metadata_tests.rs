// Historical receipt fixtures preserve the real existing resource objects.
// No fixture program is executed as an agent or service.
fn release_metadata_historicalize(f:&Fixture,source:&Source){
    use crate::proxy::service_layout::{Kind,Receipt,Node};use serde::Serialize;
    #[derive(Serialize)]struct I{schema:u32,edition:String,release:String,source:[u8;32],runtime:[u8;32],uid:u32,gid:u32,#[serde(skip_serializing_if="Option::is_none")]identity:Option<[u8;32]>}
    #[derive(Serialize)]struct P{schema:u32,intent:[u8;32],stage:Node,receipt:Receipt}
    let i=&source.identity;let pins=i.runtime_binding.client_data().unwrap();
    for(kind,uid,gid,target)in [(Kind::Service,ACCOUNT.uid,ACCOUNT.gid,None),(Kind::Review,2000,REVIEW_GID,Some(review_identity(2000))),(Kind::Review,2002,REVIEW_GID,Some(review_identity(2002))) ]{
        let journal=if kind==Kind::Service{f.installation()}else{review_journal(f,uid)};let names=kind.records();let old:serde_json::Value=serde_json::from_slice(&fs::read(journal.join(names[1])).unwrap()).unwrap();
        let mut receipt:Receipt=serde_json::from_value(old["receipt"].clone()).unwrap();receipt.release="0.0.0".into();receipt.runtime=pins.digest();
        let stamp=match &target{None=>super::super::digest(b"milvago.macos.service-layout-source.v1",&[i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]),Some(t)=>super::super::digest(b"milvago.macos.review-layout-source.v2",&[&i.runtime_binding.release_commitment(),i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes(),&t.digest()])};
        let intent=serde_json::to_vec(&I{schema:1,edition:crate::extension_update::EDITION.into(),release:"0.0.0".into(),source:stamp,runtime:pins.digest(),uid,gid,identity:target.as_ref().map(|t|t.digest())}).unwrap();
        let public=serde_json::to_vec(&receipt).unwrap();let prepared=serde_json::to_vec(&P{schema:2,intent:super::super::digest(b"milvago.macos.service-layout-intent.v1",&[&intent]),stage:serde_json::from_value(old["stage"].clone()).unwrap(),receipt}).unwrap();
        fs::write(journal.join(names[0]),intent).unwrap();for n in &names[1..]{fs::write(journal.join(n),&prepared).unwrap();}fs::write(f.path().join(kind.name(uid)).join("layout.json"),public).unwrap();
    }
    #[derive(Serialize)]struct J{schema:u32,source:[u8;32],context:[u8;32],bundle:[u8;32]}
    let bundle=i.runtime_binding.service_jobs_data().unwrap();let stamp=super::super::digest(b"milvago.macos.service-jobs-source.v2",&[&i.runtime_binding.release_commitment(),i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);
    let intent=serde_json::to_vec(&J{schema:1,source:stamp,context:bundle.context(),bundle:bundle.commitment()}).unwrap();fs::write(jobs_intent(f),&intent).unwrap();for(n,b)in bundle.files(){fs::write(jobs_output(f).join(n),b).unwrap();}
    let p=jobs_output(f).join("publication.json");let mut value:crate::proxy::service_jobs::Publication=serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();value.intent_sha256=crate::sha256_hex(&intent);value.bundle=bundle.commitment();fs::write(p,serde_json::to_vec(&value).unwrap()).unwrap();
}
fn release_metadata_originals(f:&Fixture)->Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>{
    use crate::proxy::service_layout::Kind;
    let mut paths=layout_node_paths(f);paths.push(f.path().join("service/layout.json"));paths.extend(Kind::Service.records().map(|n|f.installation().join(n)));
    for uid in [2000,2002]{paths.extend(review_paths(f,uid));paths.push(f.path().join(format!("review-{uid}/layout.json")));paths.extend(Kind::Review.records().map(|n|review_journal(f,uid).join(n)));}
    paths.extend([jobs_intent(f),jobs_output(f),jobs_output(f).join("agent.plist"),jobs_output(f).join("tls-maintenance.plist"),jobs_output(f).join("publication.json")]);
    // Root observes delegated leaf metadata, never opens their private data.
    paths.into_iter().map(|p|{let m=fs::metadata(&p).unwrap();let bytes=(m.is_file()&&m.uid()==0).then(||fs::read(&p).unwrap());(p,m.ino(),bytes)}).collect()
}
fn release_metadata_fixture()->(Fixture,[File;2],release_runtime::RuntimeSwap,Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>) {
    let(f,locks,mut swap,parts,operation)=release_binary_fixture_configuration(true,true,true);let mut before=release_binary_originals(&f);before.extend(release_review_originals(&f));before.extend(release_application_originals(&f));before.extend(release_metadata_originals(&f));
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();swap.apply_review(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();
    release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();swap.apply_application(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();(f,locks,swap,before)
}
fn release_metadata_prepare_layouts(swap:&mut release_runtime::RuntimeSwap)->Result<()>{swap.prepare_service_metadata(&||Ok(()),&||Ok(()))?;swap.prepare_all_review_metadata(&|u|Ok(review_identity(u)),&||Ok(()),&||Ok(()))}
fn release_metadata_apply_layouts(swap:&mut release_runtime::RuntimeSwap)->Result<()>{swap.apply_layout_metadata(&|u|Ok(review_identity(u)),&||Ok(()),&||Ok(()))}
#[test]
#[ignore = "isolated enrolled predecessor and authenticated runtime"]
fn macos_repair_root_routes_health_with_the_enrolled_agent_pins() {
    let (_fixture, locks, parent, view, swap) = parent_code_fixture_capture(None, true, |_, source, _, _, _| {
        let directory = source.public.directory();
        assert_ne!(source.runtime_binding.version(), env!("CARGO_PKG_VERSION"));
        assert!(crate::proxy::runtime::read_client(directory).is_err());
        let pins = source.runtime_binding.client(directory).unwrap();
        let names = pins.service_names().unwrap();
        let (team, _, _) = pins.agent().worker_parts();
        let edition = crate::extension_update::EDITION;
        assert_eq!(names.installation_health(), format!("{team}.ai.milvago.{edition}.installation-health"));
        assert_eq!(pins.service_uid(), source.account.uid);
    });
    parent_code_close(locks, parent, view, swap);
}

#[test]
#[ignore = "signed enrolled predecessor selects the original coordinator client"]
fn macos_repair_root_selects_the_enrolled_coordinator_probe() {
    let (fixture, locks, parent, view, swap) = parent_code_fixture_capture(None, true, |_, source, _, _, _| {
        let [original, _] = source.runtime_binding.installed_binaries().unwrap();
        assert_ne!(source.runtime_binding.version(), env!("CARGO_PKG_VERSION"));
        assert!(service_start::predecessor_probe_agent(source, false).is_err());
        let probe = service_start::predecessor_probe_agent(source, true).unwrap().unwrap();
        let peers = source.runtime_binding.lifecycle_peers().unwrap();
        let mut pins = network_coordinator::pins(&peers, network_lifecycle::Context::capture(source).unwrap()).unwrap();
        assert_eq!(probe.agent_for(&pins).unwrap(), &original);
        pins.context[0] ^= 1;
        assert!(probe.agent_for(&pins).is_err());
    });
    parent_code_close(locks, parent, view, swap);
    drop(fixture);
    let current = start_fixture(true);
    let source = current.source().unwrap();
    for repair in [false, true] {
        assert!(service_start::predecessor_probe_agent(&source, repair).unwrap().is_none());
    }
    source.finish().unwrap();
}

#[test]
#[ignore = "isolated enrolled predecessor service layout and root-owned receipts"]
fn macos_repair_root_verifies_layout_against_the_enrolled_release() {
    let (_fixture, locks, parent, view, swap) = parent_code_fixture_capture(None, true, |f, source, _, _, _| {
        let runtime = source.runtime_binding.client_data().unwrap();
        let check = || files::service_layout::verify_enrolled(source);
        check().unwrap();
        assert!(files::service_layout::verify_complete(&source.public, &source.installation,
            service_layout::stamp(source), runtime.digest(), source.account.uid, source.account.gid).is_err());

        let names = crate::proxy::service_layout::Kind::Service.records();
        let intent = f.installation().join(names[0]);
        let original = fs::read(&intent).unwrap();
        let change_version = |bytes: &[u8]| {
            let text = std::str::from_utf8(bytes).unwrap();
            let field = "\"release\":\"0.0.0\"";
            assert_eq!(text.matches(field).count(), 1);
            text.replace(field, &format!("\"release\":\"{}\"", env!("CARGO_PKG_VERSION"))).into_bytes()
        };
        fs::write(&intent, change_version(&original)).unwrap();
        assert!(check().is_err());
        fs::write(&intent, &original).unwrap();

        let mut paths: Vec<_> = names[1..].iter().map(|name| f.installation().join(name)).collect();
        paths.push(f.path().join("service/layout.json"));
        let mut saved = Vec::new();
        for path in paths {
            let bytes = fs::read(&path).unwrap();
            fs::write(&path, change_version(&bytes)).unwrap();
            saved.push((path, bytes));
        }
        assert!(check().is_err());
        for (path, bytes) in saved { fs::write(path, bytes).unwrap(); }
        check().unwrap();
    });
    parent_code_close(locks, parent, view, swap);
}

#[test]#[ignore="isolated service and two user layout receipts rebind runtime without replacing delegated nodes"]
fn macos_release_metadata_root_rebinds_service_and_two_users_without_new_nodes(){
    let(f,locks,mut swap,before)=release_metadata_fixture();let nodes=layout_nodes(&f);let users=[review_nodes(&f,2000),review_nodes(&f,2002)];release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();
    assert_eq!(layout_nodes(&f),nodes);assert_eq!([review_nodes(&f,2000),review_nodes(&f,2002)],users);
    let i=swap.identity().unwrap();let pins=i.runtime_binding.client_data().unwrap();let bytes=fs::read(f.path().join("service/layout.json")).unwrap();let value=crate::proxy::service_layout::Receipt::parse(&bytes,pins.digest(),ACCOUNT.uid,ACCOUNT.gid).unwrap();assert_eq!(value.release,env!("CARGO_PKG_VERSION"));
    let source=super::super::digest(b"milvago.macos.service-layout-source.v1",&[i.runtime_record.bytes(),i.provision_record.bytes(),i.state_record.bytes(),i.account.user_record.as_bytes(),i.account.group_record.as_bytes(),i.machine.as_bytes()]);
    files::service_layout::verify_complete(&i.public,&i.installation,source,pins.digest(),ACCOUNT.uid,ACCOUNT.gid).unwrap();
    for uid in [2000,2002]{let user=review_identity(uid);let b=fs::read(f.path().join(format!("review-{uid}/layout.json"))).unwrap();crate::proxy::service_layout::Receipt::parse_for(&b,pins.digest(),uid,user.gid(),crate::proxy::service_layout::Kind::Review,Some(user.digest())).unwrap();}
    assert!(!application_activation_clear(f.path()));swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated old layout parsing requires the retained signed old binding, not a release string"]
fn macos_release_metadata_root_retained_reader_does_not_relax_ordinary_version(){
    let(f,locks,swap,_)=release_metadata_fixture();let bytes=fs::read(f.path().join("service/layout.json")).unwrap();let i=swap.identity().unwrap();let pins=i.runtime_binding.client_data().unwrap();assert!(crate::proxy::service_layout::Receipt::parse(&bytes,pins.digest(),ACCOUNT.uid,ACCOUNT.gid).is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated new prepared jobs match current binding while original whole job bundle is retained"]
fn macos_release_metadata_root_replaces_job_bundle_and_keeps_original_files(){
    let(f,locks,mut swap,before)=release_metadata_fixture();let old=fs::metadata(jobs_output(&f)).unwrap().ino();let file=fs::metadata(jobs_output(&f).join("agent.plist")).unwrap().ino();release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_job_metadata(&||Ok(()),&||Ok(())).unwrap();
    let i=swap.identity().unwrap();let bundle=i.runtime_binding.service_jobs_data().unwrap();crate::proxy::service_jobs::verify_bundle(i.public.directory(),&bundle).unwrap();assert_ne!(fs::metadata(jobs_output(&f)).unwrap().ino(),old);assert_eq!(fs::metadata(f.path().join(".release-service-jobs.original")).unwrap().ino(),old);assert_eq!(fs::metadata(f.path().join(".release-service-jobs.original/agent.plist")).unwrap().ino(),file);
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated interruption after each of ten metadata receipt moves restores every original"]
fn macos_release_metadata_root_each_layout_move_preserves_whole_rollback(){
    let names=["service-layout.intent.json","service-layout.prepared.json","service-layout.delegated.json","service-layout.complete.json"];
    let old=[".release-layout-intent.original",".release-layout-prepared.original",".release-layout-delegated.original",".release-layout-complete.original"];
    for phase in 0..10{let(f,locks,mut swap,before)=release_metadata_fixture();release_metadata_prepare_layouts(&mut swap).unwrap();let fired=Cell::new(false);
        let guard=||{let a=old.iter().filter(|n|f.installation().join(n).exists()).count();let p=f.path().join("service/.release-layout.original").exists();let q=f.path().join("service/layout.json").exists();let b=names.iter().filter(|n|f.installation().join(n).exists()).count();let done=if phase<4{a==phase+1&&!p}else if phase==4{p&&!q}else if phase==5{p&&q&&b==0}else{p&&q&&b==phase-5};if done{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.apply_layout_metadata(&|u|Ok(review_identity(u)),&guard,&||Ok(())).is_err(),"{phase}");assert!(fired.get());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated interruption at all four job bundle moves is fully hot rollbackable"]
fn macos_release_metadata_root_each_job_move_preserves_whole_rollback(){
    for phase in 0..4{let(f,locks,mut swap,before)=release_metadata_fixture();release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
        let guard=||{let a=f.installation().join(".release-service-jobs-intent.original").exists();let b=f.path().join(".release-service-jobs.original").exists();let c=jobs_output(&f).exists();let d=jobs_intent(&f).exists();if match phase{0=>a&&!b,1=>b&&!c,2=>b&&c&&!d,_=>b&&c&&d}{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.apply_job_metadata(&guard,&||Ok(())).is_err());assert!(fired.get());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated job directory sync failure tracks the actual moved original before returning error"]
fn macos_release_metadata_root_job_sync_failure_keeps_owned_locator_for_rollback(){
    let(f,locks,mut swap,before)=release_metadata_fixture();release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();let armed=Cell::new(false);let m=fs::metadata(jobs_output(&f)).unwrap();
    let guard=||{if f.installation().join(".release-service-jobs-intent.original").exists()&&!armed.replace(true){files::inject_sync_fault(m.dev(),m.ino());}Ok(())};assert!(swap.apply_job_metadata(&guard,&||Ok(())).is_err());assert!(files::sync_fault_consumed());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated changed native user GUID/GID never rebinds an existing namespace to a recycled account"]
fn macos_release_metadata_root_recycled_user_or_group_is_refused_without_reclaim(){
    for which in 0..2{let(_f,locks,mut swap,before)=release_metadata_fixture();swap.prepare_service_metadata(&||Ok(()),&||Ok(())).unwrap();let changed=crate::proxy::review_user::Identity::fixture(2000,if which==0{REVIEW_GID}else{REVIEW_GID+1},if which==0{23}else{21});
        assert!(swap.prepare_review_metadata(changed.clone(),&|_|Ok(changed.clone()),&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated identity drift after preparation blocks all metadata moves"]
fn macos_release_metadata_root_user_drift_after_prepare_prevents_application(){
    let(_f,locks,mut swap,before)=release_metadata_fixture();release_metadata_prepare_layouts(&mut swap).unwrap();let changed=crate::proxy::review_user::Identity::fixture(2000,REVIEW_GID,23);
    assert!(swap.apply_layout_metadata(&|u|Ok(if u==2000{changed.clone()}else{review_identity(u)}),&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated replaced delegated lock is rejected without reclaiming or resetting it"]
fn macos_release_metadata_root_replaced_delegated_node_is_preserved_and_refused(){
    let(f,locks,mut swap,_)=release_metadata_fixture();let path=f.path().join("service/flow-service/slot-0/service.lock");let held=path.with_extension("held");fs::rename(&path,&held).unwrap();fs::write(&path,b"").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let c=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::chown(c.as_ptr(),ACCOUNT.uid,ACCOUNT.gid)},0);let inode=fs::metadata(&path).unwrap().ino();assert!(swap.prepare_service_metadata(&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert!(held.exists());assert!(!f.installation().join(".release-layout-intent.next").exists());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated foreign metadata next/backup slots and job slots are preserved"]
fn macos_release_metadata_root_unknown_metadata_and_job_slots_are_not_adopted(){
    for n in [".release-layout-intent.next",".release-layout-complete.original"]{let(f,locks,mut swap,before)=release_metadata_fixture();let p=f.installation().join(n);fs::write(&p,b"\x89PNG").unwrap();let ino=fs::metadata(&p).unwrap().ino();assert!(swap.prepare_service_metadata(&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::read(&p).unwrap(),b"\x89PNG");assert_eq!(fs::metadata(p).unwrap().ino(),ino);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);}
    let(f,locks,mut swap,before)=release_metadata_fixture();release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();let p=f.path().join(".release-service-jobs.next");fs::write(&p,b"preserve").unwrap();let ino=fs::metadata(&p).unwrap().ino();assert!(swap.prepare_job_metadata(&||Ok(()),&||Ok(())).is_err());assert_eq!(fs::metadata(p).unwrap().ino(),ino);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated substituted prepared receipt cannot be promoted or automatically repaired"]
fn macos_release_metadata_root_prepared_receipt_substitution_prevents_mutation(){
    let(f,locks,mut swap,_)=release_metadata_fixture();release_metadata_prepare_layouts(&mut swap).unwrap();retire_replace(&f.path().join("review-2000/.release-layout.next"));assert!(release_metadata_apply_layouts(&mut swap).is_err());assert!(swap.rollback(&||Ok(()),&||Ok(())).is_err());assert!(!application_activation_clear(f.path()));assert!(swap.close().is_err());for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated later runtime rollback continues with all code, resources and jobs already restored"]
fn macos_release_metadata_root_interrupted_runtime_rollback_continues_after_full_restore(){
    let(f,locks,mut swap,before)=release_metadata_fixture();release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_job_metadata(&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);assert!(swap.rollback(&||{if !f.path().join("runtime.json").exists(){fired.set(true);Err(refused())}else{Ok(())}},&||Ok(())).is_err());assert!(fired.get());release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated real users retain their private data across metadata replacement and whole-code rollback"]
fn macos_release_metadata_root_two_real_users_retain_data_and_isolation(){
    let(f,locks,mut swap,before)=release_metadata_fixture();
    let inodes=[2000,2002].map(|uid|actual_review_user_observe(&f,uid,"metadata-seed").unwrap());
    release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_job_metadata(&||Ok(()),&||Ok(())).unwrap();
    assert_eq!([2000,2002].map(|uid|actual_review_user_observe(&f,uid,"retain").unwrap()),inodes);
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);
    assert_eq!([2000,2002].map(|uid|actual_review_user_observe(&f,uid,"metadata-retain").unwrap()),inodes);release_binary_close(swap,locks);
}
