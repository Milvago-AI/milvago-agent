// Real owned subprocess, permanent service credentials and installed readers.
// Darwin spawning, historical peer authentication and signatures stay unqualified.
fn parent_service_fixture(tls:bool,tls_cap:Option<std::time::Duration>)->(Fixture,[File;2],Identity,release_parent::View,release_runtime::RuntimeSwap,release_parent::metadata::ReadContext,std::collections::BTreeSet<i32>,crate::proxy::clock::Cap){
    let captured=std::cell::RefCell::new(None);
    let(f,locks,parent,view,swap)=parent_context_fixture_configured(tls,None,true,|f,source,op,observation,publication|{
        let(capture,_)=crate::proxy::clock::Capture::fixture(1).unwrap();let original=capture.cap(std::time::Duration::from_secs(180)).unwrap();
        let next=source.runtime_binding.replacement().unwrap().requests().unwrap().1;let expected=source.runtime_binding.successor_requirements(&next).unwrap();let before=parent_jobs_fds(f);
        if let Some(cap)=tls_cap{tls_renewal::Budget::cap_next_for_test(cap);}
        let context=release_parent::metadata::capture_read_context(source,op,&expected,observation,publication,|_|Ok(if tls{vec!["a.example.com".into(),"b.example.com".into()]}else{vec![]}),&||Ok(())).unwrap();
        let owned=parent_jobs_fds(f).difference(&before).copied().collect();*captured.borrow_mut()=Some((context,owned,original));
    });let(context,owned,original)=captured.into_inner().unwrap();(f,locks,parent,view,swap,context,owned,original)
}
struct ParentServiceLauncher<'a>{f:&'a Fixture,mode:&'a str,calls:usize,delay:std::time::Duration,proof:Option<[u8;32]>}
impl ParentServiceLauncher<'_>{
    fn new<'a>(f:&'a Fixture,mode:&'a str)->ParentServiceLauncher<'a>{ParentServiceLauncher{f,mode,calls:0,delay:std::time::Duration::ZERO,proof:None}}
}
impl release_parent::metadata::ParentLauncher for ParentServiceLauncher<'_>{
    fn check(&mut self,expected:&milvago_macos_artifact_identity::ExpectedInstalledBinary,request:&crate::proxy::service_check::ParentReleaseRequest,guard:&mut dyn FnMut()->Result<()>)->Result<()>{
        self.calls+=1;assert!(self.f.source().is_err());assert_eq!(expected.role(),milvago_macos_artifact_identity::InstalledBinaryRole::Agent);
        let result=crate::proxy::install_operation::fixture_parent_service_exchange(request,expected,self.f.path(),self.mode,guard);
        if result.is_ok(){self.proof=Some(crate::proxy::service_check::public_digest(&request.bytes()?));}
        std::thread::sleep(self.delay);result
    }
}
fn parent_service_oracle(f:&Fixture,proof:[u8;32]){
    assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"ACCEPTED");
    assert_eq!(fs::read_to_string(f.path().join("proof-result/release-observed")).unwrap(),proof.iter().map(|b|format!("{b:02x}")).collect::<String>());
}
#[test]#[ignore="isolated historical parent obtains actual service facts only after owned nonce reply EOF exit0 and reap"]
fn macos_parent_service_root_actual_reader_binds_original_tls_and_new_runtime(){
    for tls in [false,true]{let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(tls,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();
        let mut launcher=ParentServiceLauncher::new(&f,if tls{"nonce-parent-tls"}else{"nonce-parent-no-tls"});
        let ready=context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).unwrap();assert_eq!(launcher.calls,1);parent_service_oracle(&f,launcher.proof.unwrap());
        let facts=ready.facts(&parent,&view,&code,&||Ok(())).unwrap();assert_eq!(facts.tls.is_some(),tls);assert_eq!(facts.runtime,crate::proxy::service_check::public_digest(view.expected_runtime().unwrap()));assert_eq!(ready.witness(&parent,&view,&code,&||Ok(())).unwrap(),facts.commitment().unwrap());
        ready.close(&parent,&view,&code,&||Ok(())).unwrap();parent_context_closed(&f,&owned);code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated valid measured facts followed by trailing bytes or nonzero exit cannot produce readiness"]
fn macos_parent_service_root_late_protocol_or_exit_failure_is_refused(){
    for mode in ["nonce-parent-tls-trailing-frame","nonce-parent-tls-reply-then-fail"]{let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(true,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,mode);
        assert!(context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).is_err());assert_eq!(launcher.calls,1);assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"ACCEPTED");parent_context_closed(&f,&owned);
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated missing EOF and blocked child respect original guard and are owned killed and reaped"]
fn macos_parent_service_root_unclosed_and_blocked_children_are_bounded(){
    for mode in ["nonce-parent-tls-no-eof","nonce-parent-tls-block"]{let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(true,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,mode);let started=Instant::now();let deadline=started+std::time::Duration::from_secs(2);let guard=||if Instant::now()<deadline{Ok(())}else{Err(refused())};
        assert!(context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&guard).is_err());assert_eq!(launcher.calls,1);assert!(started.elapsed()<std::time::Duration::from_secs(4));parent_context_closed(&f,&owned);
        if mode.ends_with("no-eof"){assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"ACCEPTED");}
        // Expiry may poison code during its own check; every owner must still close.
        let _=code.close(&view,&||Ok(()));parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated account or machine changes before or after actual service execution cannot yield readiness"]
fn macos_parent_service_root_identity_observed_before_and_after_reader(){
    for after in [false,true]{let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(false,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,"nonce-parent-no-tls");let count=Cell::new(0);
        assert!(context.observe(&parent,&view,&mut code,&original,||{let n=count.get();count.set(n+1);Ok((ACCOUNT,if !after||n>0{"changed machine".into()}else{MACHINE.into()}))},&mut launcher,&||Ok(())).is_err());assert_eq!(launcher.calls,usize::from(after));assert_eq!(count.get(),if after{2}else{1});parent_context_closed(&f,&owned);
        code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
    }
}
#[test]#[ignore="isolated bad retained code cannot launch a worker or be repaired into readiness"]
fn macos_parent_service_root_code_refusal_precedes_process_creation(){
    let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(false,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();ctl.binary_bad.set(true);let mut launcher=ParentServiceLauncher::new(&f,"nonce-parent-no-tls");
    assert!(context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).is_err());assert_eq!(launcher.calls,0);parent_context_closed(&f,&owned);ctl.binary_bad.set(false);assert!(code.revalidate(&view,&||Ok(())).is_err());assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated substituted code after a successful actual service read invalidates the retained readiness"]
fn macos_parent_service_root_code_replacement_invalidates_ready_facts(){
    let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(false,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,"nonce-parent-no-tls");
    let ready=context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).unwrap();parent_service_oracle(&f,launcher.proof.unwrap());retire_replace(&jobs_agent(&f));
    assert!(ready.facts(&parent,&view,&code,&||Ok(())).is_err());assert!(ready.close(&parent,&view,&code,&||Ok(())).is_err());parent_context_closed(&f,&owned);assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);assert!(swap.close().is_err());view.close().unwrap();parent.finish().unwrap();for lock in locks{files::close(lock).unwrap();}
}
#[test]#[ignore="isolated an already measured reply cannot renew the pre-Go TLS monotonic deadline"]
fn macos_parent_service_root_original_tls_budget_survives_real_reply(){
    let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(true,Some(std::time::Duration::from_secs(5)));let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,"nonce-parent-tls");launcher.delay=std::time::Duration::from_millis(5100);
    assert!(context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).is_err());assert_eq!(launcher.calls,1);parent_service_oracle(&f,launcher.proof.unwrap());parent_context_closed(&f,&owned);code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated final readiness close failure is terminal and closes all original context owners"]
fn macos_parent_service_root_final_guard_failure_still_closes_every_owner(){
    let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(true,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,"nonce-parent-tls");
    let ready=context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).unwrap();assert!(ready.close(&parent,&view,&code,&||Err(refused())).is_err());parent_context_closed(&f,&owned);assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated closing the original typed continuous cap invalidates a real successful service read"]
fn macos_parent_service_root_closed_original_clock_cannot_be_replaced_by_wire_end(){
    let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(false,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,"nonce-parent-no-tls");
    let ready=context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).unwrap();parent_service_oracle(&f,launcher.proof.unwrap());original.close();
    assert!(ready.facts(&parent,&view,&code,&||Ok(())).is_err());assert!(ready.close(&parent,&view,&code,&||Ok(())).is_err());parent_context_closed(&f,&owned);assert!(code.close(&view,&||Ok(())).is_err());parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
#[test]#[ignore="isolated service-private state is measured independently and cannot echo Root expectations after credential change"]
fn macos_parent_service_root_changed_service_state_cannot_echo_expected_facts(){
    let(f,locks,parent,view,swap,context,owned,original)=parent_service_fixture(true,None);let ctl=ParentCodeControl::default();let mut code=release_parent::code::Retained::open(&view,&parent,|_|Ok(ParentCodeObservation::open(&f,ctl.clone())),&||Ok(())).unwrap();let mut launcher=ParentServiceLauncher::new(&f,"nonce-parent-tls-changed-credential");
    assert!(context.observe(&parent,&view,&mut code,&original,||Ok((ACCOUNT,MACHINE.into())),&mut launcher,&||Ok(())).is_err());assert_eq!(launcher.calls,1);assert!(launcher.proof.is_none());assert_eq!(fs::read(f.path().join("proof-result/outcome")).unwrap(),b"REFUSED!");parent_context_closed(&f,&owned);code.close(&view,&||Ok(())).unwrap();parent_code_closed(&ctl);parent_code_close(locks,parent,view,swap);
}
