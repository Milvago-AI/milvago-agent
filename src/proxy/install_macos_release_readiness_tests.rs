// Model the historical producer before mutation. Its dummy executable is never
// run; only the new service reader executes under its real Linux credentials.
fn prepare_historical_maintenance(f: &Fixture, source: &Source, anchor: &Anchor) {
    let stamp = crate::proxy::policy::digest(b"milvago.macos.tls-maintenance-source.v1",
        &[&tls_policy::context(source, anchor.private.bytes())]);
    files::tls_maintenance::prepare(&source.public, &source.installation, stamp, ACCOUNT.uid, ACCOUNT.gid,
        false, || source.check(), &|| source.operation().check()).unwrap().close().unwrap();
    let old = source.origin_version();
    if old != env!("CARGO_PKG_VERSION") {
        // Model the old producer before preparation commits these inode witnesses.
        // Production creation can write only the running producer's own version.
        assert!(tls_maintenance::reopen(source, anchor).is_err());
        let current_field = format!("\"release\":\"{}\"", env!("CARGO_PKG_VERSION"));
        let old_field = format!("\"release\":\"{old}\"");
        for name in ["tls-maintenance.intent.json", "tls-maintenance.complete.json"] {
            let path = f.installation().join(name);
            let original = fs::read_to_string(&path).unwrap();
            assert_eq!(original.matches(&current_field).count(), 1);
            fs::write(path, original.replace(&current_field, &old_field)).unwrap();
        }
    }
    tls_maintenance::reopen(source, anchor).unwrap().close().unwrap();
}

fn release_ready_historical_service(f:&Fixture,source:&Source,tls:bool){
    let anchor=Anchor::capture(source).unwrap();
    handoff_phase(source,&anchor,None,false,||Ok((ACCOUNT,MACHINE.into()))).unwrap().close().unwrap();
    prepare_historical_maintenance(f, source, &anchor);
    if tls{
        use crate::proxy::tls_material::issuer;
        let binding=Binding::parse(anchor.private.bytes(),crate::extension_update::EDITION).unwrap();
        let(inputs,historical)=super::super::VerifiedInputs::observe_binding(source.current_state(),super::super::BindingRef::Mac(&binding),None).unwrap();assert!(!historical);
        let installation=inputs.installation_digest().iter().map(|b|format!("{b:02x}")).collect::<String>();let hosts=vec!["a.example.com".to_string(),"b.example.com".into()];
        let roots:serde_json::Value=serde_json::from_slice(&preparation_input(true)).unwrap();
        let bytes=serde_json::to_vec(&serde_json::json!({"schema":1,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"installation":installation,"roots":roots["roots"]})).unwrap();
        let upstreams=issuer::Upstreams::from_request(&bytes,&installation).unwrap();let stamp=tls_issue::source_stamp(source,anchor.private.bytes());
        let lease=||source.operation().check();let guard=||source.check();
        let upstream=files::upstreams::publish_retained(&source.public,&source.installation,stamp,&installation,&upstreams,guard,&lease).unwrap();
        let context=issuer::context(&hosts,&upstreams,&installation,ACCOUNT.uid).unwrap();let scope=super::super::digest(b"milvago.proxy.tls-issuance-scope.v1",&[&inputs.policy_digest(),&inputs.catalog_digest(),&serde_json::to_vec(&hosts).unwrap()]);
        let issuance=files::tls_issue::publish_retained(&source.public,&source.installation,stamp,context,scope,upstreams.commitment(),ACCOUNT.uid,ACCOUNT.gid,
            ||issuer::prepare(&hosts,&upstreams,&installation,ACCOUNT.uid,milvago_browser_agent::Timestamp::now()).map_err(|_|refused()),guard,&lease).unwrap();
        let import=files::tls::publish_retained(&source.public,&source.installation,tls_import_stamp(source,anchor.private.bytes()),issuance.material(),ACCOUNT.uid,ACCOUNT.gid,guard,&lease).unwrap();
        import.close().and(issuance.close()).and(upstream.close()).unwrap();
    }
    anchor.close().unwrap();bp_oracle_paths(f);
}
fn release_ready_historical_preparation(source:&Source,tls:bool){
    // Deliberately stale for exchange tests. The new readiness must replace it.
    release_historical_preparation_with_facts(source,tls,[7;32])
}
fn release_historical_preparation_with_facts(source:&Source,tls:bool,service:[u8;32]){
    #[derive(serde::Serialize)]struct Intent{schema:u32,kind:&'static str,installation:String,release:[u8;32],source:[u8;32],policy:[u8;32],catalogue:[u8;32],native_hosts:Vec<String>,upstreams:Option<[u8;32]>}
    #[derive(serde::Serialize)]struct Tls{upstreams:[[u8;32];2],issuance:[[u8;32];2],import:[[u8;32];3]}
    #[derive(serde::Serialize)]struct Complete{schema:u32,kind:&'static str,intent:[u8;32],anchor:[[u8;32];2],handoff:[[u8;32];4],maintenance:[[u8;32];2],tls:Option<Tls>,components:[[u8;32];2],service:[u8;32]}
    let anchor=Anchor::capture(source).unwrap();let binding=Binding::parse(anchor.private.bytes(),crate::extension_update::EDITION).unwrap();
    let(inputs,_)=super::super::VerifiedInputs::observe_binding(source.current_state(),super::super::BindingRef::Mac(&binding),None).unwrap();let installation=inputs.installation_digest().iter().map(|b|format!("{b:02x}")).collect::<String>();
    let upstream=if tls{Some(files::tls::child(&source.installation,"tls-upstream",true).unwrap())}else{None};
    let upstreams=upstream.as_ref().map(|p|crate::proxy::tls_material::issuer::Upstreams::read(p.directory(),&installation).unwrap().commitment());
    let bytes=serde_json::to_vec(&Intent{schema:3,kind:"macos-installation-preparation",installation,release:source.runtime_binding.release_commitment(),source:tls_issue::source_stamp(source,anchor.private.bytes()),policy:inputs.policy_digest(),catalogue:inputs.catalog_digest(),native_hosts:if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]},upstreams}).unwrap();
    let intent=source.installation.create_leased("installation-preparation.intent.json",&bytes,0o600,&||source.operation().check()).unwrap();
    let handoff=files::reopen_handoff(&source.public,&source.installation,handoff_stamp(source,&anchor),ACCOUNT.uid,ACCOUNT.gid).unwrap();let maintenance=tls_maintenance::reopen(source,&anchor).unwrap();
    let components=[source.installation.record_exact(files::components::INTENT,16384,0o600).unwrap(),source.installation.record_exact(files::components::COMPLETE,16384,0o600).unwrap()];
    let mut records=vec![];
    let mut witness=|root:&RootDirectory,name:&'static str,private:bool|{let r=root.record_exact(name,4096,if private{0o600}else{0o644}).unwrap();let value=r.witness();records.push(r);value};
    let public_tls=if tls{Some(files::tls::child(&source.public,"proxy-tls",false).unwrap())}else{None};
    let tls=if let(Some(upstream),Some(public_tls))=(&upstream,&public_tls){Some(Tls{upstreams:[witness(&source.installation,"tls-upstream.intent.json",true),witness(upstream,"upstream-publication.json",true)],issuance:[witness(&source.installation,"tls-issuance.intent.json",true),witness(&source.installation,"tls-issuance.complete.json",true)],import:[witness(&source.installation,"tls-import.intent.json",true),witness(&source.installation,"tls-import.complete.json",true),witness(public_tls,"generation.json",false)]})}else{None};
    let bytes=serde_json::to_vec(&Complete{schema:3,kind:"macos-installation-preparation",intent:intent.witness(),anchor:[&anchor.private,&anchor.public].map(Record::witness),handoff:handoff.witnesses(),maintenance:maintenance.witnesses(),tls,components:components.each_ref().map(Record::witness),service}).unwrap();
    source.installation.create_leased("installation-preparation.complete.json",&bytes,0o600,&||source.operation().check()).unwrap().close().unwrap();
    for r in records.into_iter().chain(components){r.close().unwrap();}intent.close().unwrap();handoff.close().unwrap();maintenance.close().unwrap();anchor.close().unwrap();upstream.map(RootDirectory::close).transpose().unwrap();public_tls.map(RootDirectory::close).transpose().unwrap();
}
fn release_ready_fixture(tls:bool,prepared:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    release_ready_fixture_launchd(tls,prepared,false)
}
fn release_ready_fixture_launchd(tls:bool,prepared:bool,launchd:bool)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    release_ready_fixture_start(tls,prepared,launchd,None)
}
fn release_ready_fixture_start(tls:bool,prepared:bool,launchd:bool,start:Option<(usize,bool)>)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    release_ready_fixture_coordinator(tls,prepared,launchd,start,0)
}
fn release_ready_fixture_coordinator(tls:bool,prepared:bool,launchd:bool,start:Option<(usize,bool)>,coordinator:u8)->(Fixture,[File;2],release_runtime::RuntimeSwap){
    release_ready_fixture_coordinator_with(tls,prepared,launchd,start,coordinator,|_,_|{})
}
fn release_ready_fixture_coordinator_with(tls:bool,prepared:bool,launchd:bool,start:Option<(usize,bool)>,coordinator:u8,before_swap:impl FnOnce(&Fixture,&Identity))->(Fixture,[File;2],release_runtime::RuntimeSwap){
    let(f,locks,mut swap,parts,operation)=release_binary_fixture_coordinator_with(true,true,true,true,true,tls,prepared,launchd,start,coordinator,before_swap);
    release_binary_prepare(&f,&mut swap,parts,operation,&|_|Ok(()),&||Ok(())).unwrap();swap.apply_binaries(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();
    release_review_prepare(&f,&mut swap,parts,operation,RbCtl::default(),&|_|Ok(()),&||Ok(())).unwrap();swap.apply_review(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();
    release_application_prepare(&f,&mut swap,parts,operation,AbCtl::default(),&|_|Ok(()),&|e|release_application_staged(&f,e),&||Ok(())).unwrap();swap.apply_application(&|_|Ok(()),&||Ok(()),&||Ok(())).unwrap();
    release_metadata_prepare_layouts(&mut swap).unwrap();release_metadata_apply_layouts(&mut swap).unwrap();swap.prepare_job_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_job_metadata(&||Ok(()),&||Ok(())).unwrap();
    swap.prepare_component_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_component_metadata(&||Ok(()),&||Ok(())).unwrap();(f,locks,swap)
}
struct ReadyLauncher<'a>{f:&'a Fixture,mode:&'a str,observed:std::rc::Rc<Cell<Option<[u8;32]>>>}
impl preflight::release::bound::Launcher for ReadyLauncher<'_>{
    fn check(&mut self,identity:&Identity,request:&crate::proxy::service_check::ReleaseRequest,guard:&mut dyn FnMut()->Result<()>)->Result<()>{
        assert!(self.f.source().is_err());identity.operation().check()?;
        let result=crate::proxy::install_operation::fixture_release_service_exchange(request,self.f.path(),self.mode,guard);
        if result.is_ok(){nonce_read_oracle(self.f,request);self.observed.set(Some(request.expected.commitment()?));}result
    }
}
fn release_ready_observe(f:&Fixture,swap:&mut release_runtime::RuntimeSwap,tls:bool,mode:&str)->std::rc::Rc<Cell<Option<[u8;32]>>>{
    let observed=std::rc::Rc::new(Cell::new(None));let mut launcher=ReadyLauncher{f,mode,observed:observed.clone()};
    swap.observe_service(|_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(()),&||Ok(())).unwrap();observed
}
fn ready_original_preparation(f:&Fixture)->Vec<(std::path::PathBuf,u64,Option<Vec<u8>>)>{
    ["installation-preparation.intent.json","installation-preparation.complete.json"].into_iter().filter_map(|n|{let p=f.installation().join(n);p.exists().then(||{let m=fs::metadata(&p).unwrap();let bytes=fs::read(&p).unwrap();(p,m.ino(),Some(bytes))})}).collect()
}
fn ready_check_completion(f:&Fixture,swap:&release_runtime::RuntimeSwap,facts:[u8;32]){
    let i=swap.identity().unwrap();let intent=i.installation.record_exact("installation-preparation.intent.json",16384,0o600).unwrap();let complete=i.installation.record_exact("installation-preparation.complete.json",16384,0o600).unwrap();
    let a:serde_json::Value=serde_json::from_slice(intent.bytes()).unwrap();let b:serde_json::Value=serde_json::from_slice(complete.bytes()).unwrap();
    assert_eq!(a["schema"],3);assert_eq!(a["release"],serde_json::json!(i.runtime_binding.release_commitment()));assert_eq!(a["source"],serde_json::json!(tls_issue::source_stamp(i,&fs::read(f.private()).unwrap())));
    assert_eq!(b["intent"],serde_json::json!(intent.witness()));assert_eq!(b["service"],serde_json::json!(facts));assert_ne!(facts,[7;32]);
    assert_eq!(swap.preparation_witness(&||Ok(()),&||Ok(())).unwrap(),complete.witness());
    intent.close().unwrap();complete.close().unwrap();assert!(!application_activation_clear(f.path()));assert!(f.source().is_err());
}
#[test]#[ignore="isolated actual post-replacement service observation and new preparation records"]
fn macos_release_readiness_root_current_service_rebinds_preparation_and_rolls_back_originals(){
    let(f,locks,mut swap)=release_ready_fixture(false,true);let before=ready_original_preparation(&f);let origin=fs::read(f.installation().join(release_origin::NAME)).unwrap();
    assert!(swap.service_facts(&||Ok(()),&||Ok(())).is_err());assert!(swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).is_err());
    let observed=release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");let facts=swap.service_facts(&||Ok(()),&||Ok(())).unwrap();assert_eq!(Some(facts),observed.get());
    swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();ready_check_completion(&f,&swap,facts);
    for (index,name)in [".release-preparation-intent.original",".release-preparation-complete.original"].into_iter().enumerate(){assert_eq!(fs::metadata(f.installation().join(name)).unwrap().ino(),before[index].1);}
    assert_eq!(fs::read(f.installation().join(release_origin::NAME)).unwrap(),origin);
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);assert!(swap.service_facts(&||Ok(()),&||Ok(())).is_err());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated actual post-replacement TLS observation keeps original issuer and enrollment"]
fn macos_release_readiness_root_tls_origin_and_keys_survive_new_preparation(){
    let(f,locks,mut swap)=release_ready_fixture(true,true);let key=fs::read(f.installation().join("tls-issuer/issuer-ca.pk8")).unwrap();let anchor=fs::read(f.private()).unwrap();let root=fs::read(f.registration().join("state.bin")).unwrap();
    let observed=release_ready_observe(&f,&mut swap,true,"nonce-release-tls");let facts=observed.get().unwrap();
    swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();ready_check_completion(&f,&swap,facts);
    assert_eq!(fs::read(f.installation().join("tls-issuer/issuer-ca.pk8")).unwrap(),key);assert_eq!(fs::read(f.private()).unwrap(),anchor);assert_eq!(fs::read(f.registration().join("state.bin")).unwrap(),root);
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();assert_eq!(fs::read(f.installation().join("tls-issuer/issuer-ca.pk8")).unwrap(),key);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated current preparation records can be read by the ordinary checker after synthetic commit"]
fn macos_release_readiness_root_published_intent_witness_uses_the_real_final_inode_and_name(){
    let(f,locks,mut swap)=release_ready_fixture(true,true);let observed=release_ready_observe(&f,&mut swap,true,"nonce-release-tls");
    swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();let inode=fs::metadata(f.installation().join(".release-preparation-intent.next")).unwrap().ino();
    swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();assert_eq!(fs::metadata(preparation_intent(&f)).unwrap().ino(),inode);let facts=observed.get().unwrap();
    release_binary_close(swap,locks);
    // Fixture-only removal models a completed native commit. Product code in
    // this lot never clears any marker or starts a job.
    fs::remove_file(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)).unwrap();
    let source=f.source().unwrap();let prepared=preparation::PreparedEvidence::capture(&source).unwrap();assert_eq!(prepared.service_facts(),facts);prepared.close().unwrap();source.finish().unwrap();
}
#[test]#[ignore="isolated legacy absence is preserved when new preparation metadata is rolled back"]
fn macos_release_readiness_root_legacy_preparation_absence_is_not_adopted_on_rollback(){
    let(f,locks,mut swap)=release_ready_fixture(false,false);assert!(!preparation_intent(&f).exists());release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");
    swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();assert!(preparation_complete(&f).exists());
    swap.rollback(&||Ok(()),&||Ok(())).unwrap();assert!(!preparation_intent(&f).exists()&&!preparation_complete(&f).exists());assert!(!f.installation().join(".release-preparation-intent.original").exists());release_binary_close(swap,locks);
}
#[test]#[ignore="isolated each of four exclusive preparation moves preserves original objects on rollback"]
fn macos_release_readiness_root_each_interrupted_preparation_move_restores_originals(){
    for phase in 0..4{
        let(f,locks,mut swap)=release_ready_fixture(false,true);let before=ready_original_preparation(&f);release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();let fired=Cell::new(false);
        let guard=||->Result<()>{let root=f.installation();let a=root.join(".release-preparation-intent.original").exists();let b=root.join(".release-preparation-complete.original").exists();let c=preparation_intent(&f).exists();let d=preparation_complete(&f).exists();
            let stop=match phase{0=>a&&!b,1=>a&&b&&!c,2=>a&&b&&c&&!d,_=>a&&b&&c&&d};if stop{fired.set(true);Err(refused())}else{Ok(())}};
        assert!(swap.apply_preparation_metadata(&guard,&||Ok(())).is_err());assert!(fired.get());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
    }
}
#[test]#[ignore="isolated rename sync failure retains updated locators for rollback"]
fn macos_release_readiness_root_sync_failure_after_rename_can_restore_originals(){
    let(f,locks,mut swap)=release_ready_fixture(false,true);let before=ready_original_preparation(&f);release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();let injected=Cell::new(false);let metadata=fs::metadata(preparation_intent(&f)).unwrap();
    let guard=||{if !injected.replace(true){files::inject_sync_fault(metadata.dev(),metadata.ino());}Ok(())};
    assert!(swap.apply_preparation_metadata(&guard,&||Ok(())).is_err());assert!(injected.get()&&files::sync_fault_consumed());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated partially prepared metadata cannot be completed by replay or adoption"]
fn macos_release_readiness_root_partial_preparation_is_preserved_and_originals_can_restore(){
    let(f,locks,mut swap)=release_ready_fixture(false,true);let before=ready_original_preparation(&f);release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");
    let guard=||{if f.installation().join(".release-preparation-intent.next").exists(){Err(refused())}else{Ok(())}};
    assert!(swap.prepare_preparation_metadata(&guard,&||Ok(())).is_err());assert!(f.installation().join(".release-preparation-intent.next").exists());assert!(!f.installation().join(".release-preparation-complete.next").exists());
    assert!(swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_unchanged(&before);release_binary_close(swap,locks);
}
#[test]#[ignore="isolated equal-content next inode substitution is refused without overwriting originals"]
fn macos_release_readiness_root_substituted_next_metadata_cannot_publish(){
    let(f,locks,mut swap)=release_ready_fixture(false,true);let before=ready_original_preparation(&f);release_ready_observe(&f,&mut swap,false,"nonce-release-no-tls");swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).unwrap();
    let path=f.installation().join(".release-preparation-intent.next");let bytes=fs::read(&path).unwrap();fs::rename(&path,f.installation().join("kept-preparation-inode")).unwrap();fs::write(&path,&bytes).unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o600)).unwrap();let inode=fs::metadata(&path).unwrap().ino();
    assert!(swap.apply_preparation_metadata(&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);assert_eq!(fs::metadata(path).unwrap().ino(),inode);assert!(!application_activation_clear(f.path()));assert!(swap.close().is_err());for l in locks{files::close(l).unwrap();}
}
#[test]#[ignore="isolated failed service observation cannot supply preparation facts"]
fn macos_release_readiness_root_failed_service_reply_cannot_regenerate_preparation(){
    let(f,locks,mut swap)=release_ready_fixture(true,true);let before=ready_original_preparation(&f);let mut launcher=ReadyLauncher{f:&f,mode:"nonce-release-wrong-nonce",observed:Default::default()};
    assert!(swap.observe_service(|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(()),&||Ok(())).is_err());
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"ACCEPTED");
    assert!(swap.service_facts(&||Ok(()),&||Ok(())).is_err());assert!(swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).is_err());release_binary_unchanged(&before);swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated all components must be applied before any service readiness exchange"]
fn macos_release_readiness_root_component_progress_alone_cannot_create_service_facts(){
    let(f,locks,mut swap,_)=release_components_fixture(true);let mut launcher=ReadyLauncher{f:&f,mode:"nonce-release-no-tls",observed:Default::default()};let selected=Cell::new(false);
    assert!(swap.observe_service(|_|{selected.set(true);Ok(vec![])},||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(()),&||Ok(())).is_err());assert!(!selected.get());
    assert!(swap.service_facts(&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated account change after actual child result invalidates readiness"]
fn macos_release_readiness_root_account_observer_change_refuses_typed_result(){
    let(f,locks,mut swap)=release_ready_fixture(false,true);let mut launcher=ReadyLauncher{f:&f,mode:"nonce-release-no-tls",observed:Default::default()};let calls=Cell::new(0);
    let observe=||{calls.set(calls.get()+1);let mut account=ACCOUNT;if calls.get()>1{account.user_record=uuid::Uuid::new_v4();}Ok((account,MACHINE.into()))};
    assert!(swap.observe_service(|_|Ok(vec![]),observe,&mut launcher,&||Ok(()),&||Ok(())).is_err());assert!(calls.get()>1);assert!(swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated original TLS expiry budget cannot be reset by update readiness"]
fn macos_release_readiness_root_tls_budget_expiry_refuses_metadata_preparation(){
    let(f,locks,mut swap)=release_ready_fixture(true,true);tls_renewal::Budget::cap_next_for_test(std::time::Duration::from_millis(1));let mut launcher=ReadyLauncher{f:&f,mode:"nonce-release-tls",observed:Default::default()};
    assert!(swap.observe_service(|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(()),&||Ok(())).is_err());assert!(tls_renewal::Budget::cap_consumed_for_test());
    assert!(swap.prepare_preparation_metadata(&||Ok(()),&||Ok(())).is_err());swap.rollback(&||Ok(()),&||Ok(())).unwrap();release_binary_close(swap,locks);
}
#[test]#[ignore="isolated unknown or invalid preparation objects refuse before any mutation intent or fence"]
fn macos_release_readiness_root_invalid_original_pair_and_foreign_slots_are_preserved(){
    for names in [vec!["installation-preparation.intent.json"],vec!["installation-preparation.intent.json","installation-preparation.complete.json"],vec![".release-preparation-intent.next"],vec![".release-preparation-complete.next"],vec![".release-preparation-intent.original"],vec![".release-preparation-complete.original"]]{
        let(f,locks,identity)=runtime_swap_fixture();let before=runtime_swap_originals(&f);
        for name in &names{let path=f.installation().join(name);fs::write(&path,b"\x89PNG\r\n").unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o600)).unwrap();}
        assert!(release_runtime::RuntimeSwap::prepare(identity,uuid::Uuid::new_v4(),&||Ok(()),&||Ok(())).is_err());runtime_swap_unchanged(&before);
        assert!(!f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION).exists());assert!(!f.installation().join("release-mutation.intent.json").exists());
        for name in names{assert_eq!(fs::read(f.installation().join(name)).unwrap(),b"\x89PNG\r\n");}for l in locks{files::close(l).unwrap();}
    }
}
fn ready_fenced_identity(f:&Fixture)->Identity{
    #[derive(serde::Serialize)]struct Fence{schema:u32,operation:uuid::Uuid,intent:[u8;32],previous:[u8;32],current:[u8;32]}
    let Source{identity,policy}=f.source().unwrap();policy.close().unwrap();
    let bytes=serde_json::to_vec(&Fence{schema:1,operation:uuid::Uuid::new_v4(),intent:[1;32],previous:[2;32],current:[3;32]}).unwrap();
    identity.public.create_leased(crate::proxy::service_launchd::RELEASE_MUTATION,&bytes,0o644,&||identity.operation().check()).unwrap().close().unwrap();identity
}
#[test]#[ignore="isolated current signed policy overlay is compared to actual service data instead of old facts"]
fn macos_release_readiness_root_current_policy_overlay_requires_actual_matching_service_documents(){
    let(f,_)=preparation_retry_fixture(false);let request=f.policy_request(8,4);f.refresh_policy(&request).unwrap();
    fs::write(f.path().join("fixture-policy-current.json"),request).unwrap();fs::set_permissions(f.path().join("fixture-policy-current.json"),fs::Permissions::from_mode(0o644)).unwrap();
    let source=f.source().unwrap();assert!(preparation::PreparedEvidence::capture(&source).is_err());source.finish().unwrap();
    let identity=ready_fenced_identity(&f);let mut launcher=ReadyLauncher{f:&f,mode:"nonce-release-current-policy-no-tls",observed:Default::default()};
    let observation=preflight::release::bound::verify(&identity,|_|Ok(vec![]),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(()),&||identity.operation().check()).unwrap();
    let facts=observation.facts(&identity,&||Ok(())).unwrap();assert_eq!(Some(facts.commitment().unwrap()),launcher.observed.get());
    assert!(!application_activation_clear(f.path()));observation.close().unwrap();identity.finish().unwrap();
}
#[test]#[ignore="isolated equivalent signed overlay preserves completed preparation while changed documents do not"]
fn macos_release_readiness_root_ordinary_checker_accepts_only_matching_current_policy_overlay(){
    let(f,_)=preparation_retry_fixture(false);let before=fs::read(preparation_complete(&f)).unwrap();
    let source=f.source().unwrap();let anchor=Binding::parse(&fs::read(f.private()).unwrap(),crate::extension_update::EDITION).unwrap();let request=tls_policy::export(source.current_state(),&anchor).unwrap();source.finish().unwrap();
    f.refresh_policy(&request).unwrap();let source=f.source().unwrap();preparation::PreparedEvidence::capture(&source).unwrap().close().unwrap();source.finish().unwrap();
    let request=f.policy_request(8,4);f.refresh_policy(&request).unwrap();let source=f.source().unwrap();assert!(preparation::PreparedEvidence::capture(&source).is_err());source.finish().unwrap();
    assert_eq!(fs::read(preparation_complete(&f)).unwrap(),before);
}
#[test]#[ignore="isolated readonly Root view and actual service reader use a renewed TLS generation"]
fn macos_release_readiness_root_current_tls_reader_accepts_authenticated_renewal_without_exposing_keys(){
    let f=installed_renewal_fixture(true);renew_installed(&f).unwrap();let fixture=&f.fixture;
    let bin=fixture.path().join("bin");fs::create_dir(&bin).unwrap();fs::set_permissions(&bin,fs::Permissions::from_mode(0o755)).unwrap();
    for(name,bytes)in [(if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"},vec![b'A';4096]),("milvago-code-verifier",vec![b'V';4096])]{let path=bin.join(name);fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o755)).unwrap();}
    let runtime=fs::read(fixture.path().join("runtime.json")).unwrap();let intent=runtime::fixture_binary_intent(&runtime,ACCOUNT,MACHINE,&vec![b'A';4096],&vec![b'V';4096]).unwrap();fs::write(fixture.installation().join("runtime-bootstrap.json"),intent).unwrap();
    prepare_layout(fixture).unwrap();prepare_jobs(fixture).unwrap();bp_service(fixture);tls_maintenance::prepare(fixture.source().unwrap(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let ca_key=fs::read(f.issuer().join("issuer-ca.pk8")).unwrap();let receipt=fs::read(fixture.path().join("proxy-tls/generation.json")).unwrap();
    let identity=ready_fenced_identity(fixture);let mut launcher=ReadyLauncher{f:fixture,mode:"nonce-release-tls",observed:Default::default()};
    let observation=preflight::release::bound::verify(&identity,|_|Ok(vec!["a.example.com".into(),"b.example.com".into()]),||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(()),&||identity.operation().check()).unwrap();
    let facts=observation.facts(&identity,&||Ok(())).unwrap();assert_eq!(facts.tls,Some(crate::proxy::service_check::public_digest(&receipt)));
    assert_eq!(fs::read(f.issuer().join("issuer-ca.pk8")).unwrap(),ca_key);assert!(observation.tls_budget().is_some());observation.close().unwrap();identity.finish().unwrap();
}
