mod account_binding_tests {
use super::*;
use super::super::account_binding::InstalledServiceAccount;
use std::cell::Cell;

fn observed() -> Result<(Account, String)> { Ok((ACCOUNT, MACHINE.into())) }

#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_retains_the_published_installation_and_closes() {
    let f = fixture();
    f.publish().unwrap();
    let before = fs::read(f.registration().join("state.bin")).unwrap();
    let binding = InstalledServiceAccount::capture(f.source().unwrap(), observed).unwrap();
    assert_eq!(binding.uid_gid_with(observed).unwrap(), (1000, 1001));
    let identity = binding.binding_id_with(observed).unwrap();
    assert_ne!(identity, [0;32]);
    assert_eq!(identity, binding.binding_id_with(observed).unwrap());
    let enrollment=binding.enrollment_with(observed).unwrap();
    let public=Binding::parse(&fs::read(f.public()).unwrap(),crate::extension_update::EDITION).unwrap();
    assert_eq!(enrollment.installation_id().to_string(),public.enrollment.installation_id);
    assert_eq!(enrollment.device_id().to_string(),public.enrollment.device_id);
    assert_eq!(enrollment.origin(),public.enrollment.origin);
    assert_eq!(enrollment.organization_anchor(),public.enrollment.organization_anchor);
    assert!(!enrollment.profile_id().is_nil());
    let provision:serde_json::Value=serde_json::from_slice(&fs::read(f.installation().join("provision.json")).unwrap()).unwrap();
    assert_eq!(enrollment.profile_id().to_string(),provision["profile_id"].as_str().unwrap());
    assert_eq!(enrollment.signing_team(),"AAAAAAAAAA");
    binding.check_with(observed).unwrap();
    binding.finish_with(observed).unwrap();
    assert_eq!(before, fs::read(f.registration().join("state.bin")).unwrap());
    assert_eq!(fs::read(f.private()).unwrap(), fs::read(f.public()).unwrap());
}

#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_requires_both_published_anchors_and_no_pending_entry() {
    for kind in 0..5 {
        let f = fixture();
        if kind != 0 { f.publish().unwrap(); }
        match kind {
            1 => { fs::remove_file(f.public()).unwrap(); }
            2 => { fs::remove_file(f.private()).unwrap(); }
            3 => { let mut bytes = fs::read(f.public()).unwrap(); bytes.push(b' '); fs::write(f.public(), bytes).unwrap(); }
            4 => { fs::write(f.path().join(".anchor.pending"), b"pending").unwrap(); }
            _ => {}
        }
        let calls = Cell::new(0);
        assert!(InstalledServiceAccount::capture(f.source().unwrap(), || { calls.set(calls.get()+1); observed() }).is_err());
        assert_eq!(calls.get(), 0);
    }
}

#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_checks_uid_gid_both_guids_and_machine_and_never_rearms() {
    for kind in 0..6 {
        let f = fixture(); f.publish().unwrap();
        let binding = InstalledServiceAccount::capture(f.source().unwrap(), observed).unwrap();
        assert!(binding.check_with(|| {
            let account = match kind {
                0 => Account { uid: ACCOUNT.uid+1, ..ACCOUNT },
                1 => Account { gid: ACCOUNT.gid+1, ..ACCOUNT },
                2 => changed_record(false),
                3 => changed_record(true),
                _ => ACCOUNT,
            };
            if kind == 5 { return Err("synthetic native lookup failed".into()); }
            Ok((account, if kind == 4 { "macos|different-machine".into() } else { MACHINE.into() }))
        }).is_err());
        let calls = Cell::new(0);
        assert!(binding.check_with(|| { calls.set(calls.get()+1); observed() }).is_err());
        assert_eq!(calls.get(), 0);
        assert!(binding.binding_id_with(observed).is_err());
        assert!(binding.enrollment_with(observed).is_err());
        assert!(binding.finish_with(observed).is_err());
    }
}

#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_rechecks_records_after_native_observation() {
    for kind in 0..4 {
        let f = fixture(); f.publish().unwrap();
        let binding = InstalledServiceAccount::capture(f.source().unwrap(), observed).unwrap();
        assert!(binding.check_with(|| {
            let path = match kind { 0 => f.public(), 1 => f.private(), 2 => f.path().join("runtime.json"), _ => f.installation().join("provision.json") };
            let saved = fs::read(&path).unwrap();
            let replacement = f.path().join("replacement");
            fs::write(&replacement, saved).unwrap();
            let mode = fs::metadata(&path).unwrap().mode() & 0o7777;
            fs::set_permissions(&replacement, fs::Permissions::from_mode(mode)).unwrap();
            fs::rename(replacement, path).unwrap();
            observed()
        }).is_err());
        assert!(binding.finish_with(observed).is_err());
    }
}

#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_preserves_the_original_budget_before_native_work() {
    let f = fixture(); f.publish().unwrap();
    let mut source = f.source().unwrap();
    source.identity.started = Instant::now()-std::time::Duration::from_secs(31);
    let calls = Cell::new(0);
    assert!(InstalledServiceAccount::capture(source, || { calls.set(calls.get()+1); observed() }).is_err());
    assert_eq!(calls.get(), 0);
}

#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_finish_refuses_a_last_moment_account_replacement() {
    let f = fixture(); f.publish().unwrap();
    let binding = InstalledServiceAccount::capture(f.source().unwrap(), observed).unwrap();
    binding.check_with(observed).unwrap();
    assert!(binding.finish_with(|| Ok((changed_record(true), MACHINE.into()))).is_err());
    // Closing a failed lease still releases the real Source locks.
    f.source().unwrap().finish().unwrap();
}

fn job(f:&Fixture)->(std::path::PathBuf,String,std::path::PathBuf){
    let directory=f.path().join("LaunchDaemons");fs::create_dir(&directory).unwrap();
    fs::set_permissions(&directory,fs::Permissions::from_mode(0o755)).unwrap();
    let label=format!("ai.milvago.{}.example",crate::extension_update::EDITION);
    let path=directory.join(format!("{label}.plist"));fs::write(&path,b"protected job").unwrap();
    fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();(directory,label,path)
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_job_uses_exact_published_bytes_and_rechecks_around_native_action(){
    let f=fixture();f.publish().unwrap();let(directory,label,path)=job(&f);
    let binding=InstalledServiceAccount::capture(f.source().unwrap(),observed).unwrap();let calls=Cell::new(0);
    let value=binding.job_with(&directory,&label,b"protected job",observed,&||Ok(()),|named,lease|{
        assert_eq!(named,path);lease()?;calls.set(calls.get()+1);lease()?;Ok(17)
    }).unwrap();assert_eq!(value,17);assert_eq!(calls.get(),1);binding.finish_with(observed).unwrap();
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_job_rejects_names_other_editions_and_wrong_bytes_before_action(){
    let f=fixture();f.publish().unwrap();let(directory,label,_)=job(&f);
    for name in ["../example","image/png","com.example.daemon","ai.milvago.other.example","ai.milvago.community.example/child","ai.milvago.commercial.example/child","ai.milvago.community.example.plist","ai.milvago.commercial.example.plist"]{
        let binding=InstalledServiceAccount::capture(f.source().unwrap(),observed).unwrap();let called=Cell::new(false);
        assert!(binding.job_with(&directory,name,b"protected job",observed,&||Ok(()),|_,_|{called.set(true);Ok(())}).is_err());assert!(!called.get());assert!(binding.finish_with(observed).is_err());
    }
    let binding=InstalledServiceAccount::capture(f.source().unwrap(),observed).unwrap();
    assert!(binding.job_with(&directory,&label,b"wrong job",observed,&||Ok(()),|_,_|->Result<()>{panic!("unadmitted job reached native action")}).is_err());assert!(binding.finish_with(observed).is_err());
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_job_detects_replacement_and_cannot_rearm_after_restoration(){
    let f=fixture();f.publish().unwrap();let(directory,label,path)=job(&f);
    let binding=InstalledServiceAccount::capture(f.source().unwrap(),observed).unwrap();
    assert!(binding.job_with(&directory,&label,b"protected job",observed,&||Ok(()),|_,lease|{
        fs::write(&path,b"changed job")?;lease()
    }).is_err());fs::write(path,b"protected job").unwrap();assert!(binding.check_with(observed).is_err());assert!(binding.finish_with(observed).is_err());
    f.source().unwrap().finish().unwrap();
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_job_action_failure_and_late_guard_failure_never_report_success(){
    for native_failure in [false,true]{
        let f=fixture();f.publish().unwrap();let(directory,label,_)=job(&f);let late=Cell::new(false);
        let binding=InstalledServiceAccount::capture(f.source().unwrap(),observed).unwrap();
        assert!(binding.job_with(&directory,&label,b"protected job",observed,&||if late.get(){Err(refused())}else{Ok(())},|_,lease|{
            lease()?;if native_failure{return Err(refused());}late.set(true);Ok(())
        }).is_err());assert!(binding.finish_with(observed).is_err());
    }
}
#[test]#[ignore="isolated root-only filesystem fixture"]
fn macos_account_binding_root_job_refuses_a_recreated_account_inside_the_native_action(){
    let f=fixture();f.publish().unwrap();let(directory,label,_)=job(&f);let changed=Cell::new(false);
    let binding=InstalledServiceAccount::capture(f.source().unwrap(),observed).unwrap();
    assert!(binding.job_with(&directory,&label,b"protected job",||if changed.get(){Ok((changed_record(false),MACHINE.into()))}else{observed()},&||Ok(()),|_,lease|{
        changed.set(true);lease()
    }).is_err());assert!(binding.finish_with(observed).is_err());
}
}
