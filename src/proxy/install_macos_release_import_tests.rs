struct PacketMemory{bytes:std::io::Cursor<Vec<u8>>,chunk:usize}
impl release_packet::Reader for PacketMemory{
    fn read(&mut self,bytes:&mut[u8])->Result<usize>{use std::io::Read;let count=bytes.len().min(self.chunk);Ok(self.bytes.read(&mut bytes[..count])?)}
    fn close(self)->Result<()>{Ok(())}
}
fn import_fixture()->(Fixture,files::release_store::Parts,uuid::Uuid,Vec<u8>,std::path::PathBuf){
    let(f,parts,operation)=release_store_fixture();let source=f.source().unwrap();let layout=release_store_layout(&source,parts);
    let root=f.installation().join("release-source").join(operation.to_string());let mut paths:Vec<std::path::PathBuf>=Vec::new();let mut content=vec![Vec::new();files::release_store::FILES];
    for(parent,name,part)in layout.fixture_entries(){let path=parent.map_or_else(||root.join(name.clone()),|p|paths[p].join(&name));if let Some(i)=part{content[i]=fs::read(&path).unwrap();}paths.push(path);}
    source.finish().unwrap();
    let mut packet=release_packet::MAGIC.to_vec();packet.extend_from_slice(operation.as_bytes());packet.extend_from_slice(&(files::release_store::FILES as u32).to_be_bytes());packet.extend_from_slice(&0u32.to_be_bytes());
    for part in parts{packet.extend_from_slice(&part.bytes.to_be_bytes());packet.extend_from_slice(&part.sha256);}for bytes in content{packet.extend_from_slice(&bytes);}
    let candidate=f.installation().join("candidate-transfer");fs::rename(root,&candidate).unwrap();fs::remove_file(f.installation().join("release-transition.imported.json")).unwrap();
    (f,parts,operation,packet,candidate)
}
fn installed_successor_payload(candidate: &Path, agent: &str) -> (tempfile::TempDir, files::package::Package) {
    let directory = tempfile::tempdir().unwrap();
    let outer = directory.path();
    let payload = outer.join("Payload");
    for path in [
        outer.to_owned(),
        payload.clone(),
        payload.join("binary-source"),
        payload.join("review-source"),
        payload.join("application-source"),
    ] {
        if path != outer {
            fs::create_dir(&path).unwrap();
        }
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    }
    fs::copy(candidate.join(agent), outer.join(agent)).unwrap();
    fs::set_permissions(outer.join(agent), fs::Permissions::from_mode(0o755)).unwrap();
    for entry in fs::read_dir(candidate).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        let group = if entry.file_type().unwrap().is_file() {
            "binary-source"
        } else if name == "Milvago Review.app" {
            "review-source"
        } else {
            "application-source"
        };
        fs::rename(entry.path(), payload.join(group).join(name)).unwrap();
    }
    let package = files::package::Package::open(
        RootDirectory::fixture(outer, true).unwrap(),
        RootDirectory::fixture(&payload, true).unwrap(),
    )
    .unwrap();
    (directory, package)
}

#[test]
#[ignore = "isolated preparation from the package retains the enrolled predecessor and its admitted release"]
fn macos_release_root_prepares_executable_from_enrolled_package() {
    let (f, parts, _, _, candidate) = import_fixture();
    let source = f.source().unwrap();
    let held = release_transition::RetainedRequest::open(&source.installation).unwrap();
    let admission = held.bind(&source).unwrap();
    let inputs = admission.artifacts(&source).unwrap();
    let (_dir, package) = installed_successor_payload(&candidate, inputs.binaries[0].name());
    let previous = source.runtime_binding.release_commitment();
    let state = source.state_record.witness();
    let key = source.key_record.witness();
    let observe = || Ok((ACCOUNT, MACHINE.into()));
    let budget = ObservationBudget::capture(&source).unwrap();
    release_staging::prepare_enrolled_package(source, admission, &package, launchd_directory(&f),
        observe, |_| Ok(()), |_, _| Ok(ExecutableObservation { parts, inspect: &|| Ok(()) }), budget).unwrap();
    let path = f.installation().join(release_executable::RECEIPT);
    let inode = fs::metadata(&path).unwrap().ino();
    let existing = f.source().unwrap();
    assert_eq!(existing.runtime_binding.release_commitment(), previous);
    assert_eq!((existing.state_record.witness(), existing.key_record.witness()), (state, key));
    let admitted = release_transition::RetainedRequest::open(&existing.installation).unwrap().bind(&existing).unwrap();
    let budget = ObservationBudget::capture(&existing).unwrap();
    release_staging::prepare_enrolled_package(existing, admitted, &package, launchd_directory(&f),
        observe, |_| Ok(()), |_, _| Ok(ExecutableObservation { parts, inspect: &|| Ok(()) }), budget).unwrap();
    assert_eq!(fs::metadata(path).unwrap().ino(), inode);
    package.close().unwrap();
}

#[test]
#[ignore = "isolated enrolled successor loads the deposited Apple payload and imports every part"]
fn macos_release_import_root_uses_installer_payload_after_admission() {
    let (f, parts, operation, _, candidate) = import_fixture();
    let source = f.source().unwrap();
    let admitted = release_transition::Admission::open(&source).unwrap();
    let artifacts = admitted.artifacts(&source).unwrap();
    let agent = artifacts.binaries[0].name();
    let (directory, package) = installed_successor_payload(&candidate, agent);
    let payload = directory.path().join("Payload");
    let run = || -> Result<()> {
        let input =
            package.successor_input(&artifacts, source.operation(), operation, &|| Ok(()))?;
        release_import::import_admitted(
            &source,
            &admitted,
            input,
            || Ok((ACCOUNT, MACHINE.into())),
            |_| Ok(()),
            |_, _| Ok(StageObservation { parts }),
            ObservationBudget::capture(&source)?,
            admitted.publication_budget_at(milvago_browser_agent::Timestamp::now(), Instant::now(), source.operation())?,
        )
    };
    let copying = f
        .installation()
        .join("release-source")
        .join(operation.to_string());
    fs::create_dir(&copying).unwrap();
    fs::set_permissions(&copying, fs::Permissions::from_mode(0o700)).unwrap();
    let partial = copying.join(agent);
    let good = fs::read(payload.join("binary-source").join(agent)).unwrap();
    fs::write(&partial, b"incorrect prefix").unwrap();
    fs::set_permissions(&partial, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(run().is_err());
    assert_eq!(fs::read(&partial).unwrap(), b"incorrect prefix");
    fs::write(&partial, &good[..17]).unwrap();
    let partial_inode = fs::metadata(&partial).unwrap().ino();
    let alias = f.installation().join("copy-alias");
    fs::hard_link(&partial, &alias).unwrap();
    assert!(run().is_err());
    assert_eq!(fs::metadata(&alias).unwrap().len(), 17);
    fs::remove_file(alias).unwrap();
    let extra = copying.join("unexpected");
    fs::write(&extra, b"extra").unwrap();
    assert!(run().is_err());
    assert_eq!(fs::metadata(&partial).unwrap().len(), 17);
    fs::remove_file(extra).unwrap();
    run().unwrap();
    assert_eq!(fs::metadata(&partial).unwrap().ino(), partial_inode);
    assert_eq!(fs::read(&partial).unwrap(), good);
    let receipt = f.installation().join("release-transition.imported.json");
    let original = fs::metadata(&receipt).unwrap().ino();
    run().unwrap();
    assert_eq!(fs::metadata(&receipt).unwrap().ino(), original);
    fs::write(payload.join("unexpected"), b"extra").unwrap();
    assert!(run().is_err());
    fs::remove_file(payload.join("unexpected")).unwrap();
    fs::write(payload.join("binary-source").join(agent), b"wrong").unwrap();
    assert!(run().is_err());
    assert_eq!(fs::metadata(receipt).unwrap().ino(), original);
    package.close().unwrap();
    admitted.close().unwrap();
    source.finish().unwrap();
}

#[test]
#[ignore = "isolated periodic maintenance schedules a staged campaign only once"]
fn macos_release_import_root_maintenance_tracks_the_selected_campaign() {
    let (f, parts, _) = release_store_fixture();
    let installation = RootDirectory::fixture(&f.installation(), true).unwrap();
    let mailbox = tempfile::tempdir().unwrap();
    fs::set_permissions(mailbox.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let state = crate::protected_unix::Directory::fixture(mailbox.path()).unwrap();
    use release_transition::CampaignStep::{Admit, Idle, RestoreSupervisor};
    let due = || release_transition::campaign_step(&installation, &state, || panic!("unexpected supervisor probe"));
    assert_eq!(due().unwrap(), Idle);
    let notice = mailbox.path().join("update-campaign.json");
    fs::write(&notice, b"fixture").unwrap();
    fs::set_permissions(&notice, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(due().unwrap(), Admit);
    stage_release(&f, parts, || Ok((ACCOUNT, MACHINE.into()))).unwrap();
    let retained = release_transition::RetainedRequest::open(&installation).unwrap();
    let path = mailbox.path().join("update-runtime.json");
    fs::write(&path, retained.candidate()).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    retained.close().unwrap();
    assert_eq!(due().unwrap(), Admit);
    prepare_executable(&f, parts).unwrap();
    let observed = |loaded| release_transition::campaign_step(&installation, &state, || Ok(loaded));
    assert_eq!(observed(true).unwrap(), Idle);
    assert_eq!(observed(false).unwrap(), RestoreSupervisor);
    assert!(release_transition::campaign_step(&installation, &state, || Err(refused())).is_err());
    let receipt = f.installation().join("release-transition.executable.json");
    let before = (fs::metadata(&receipt).unwrap().ino(), fs::read(&receipt).unwrap());
    observed(false).unwrap().run(|| Ok(()), || panic!("unexpected package reinstall"),
        || prepare_executable(&f, parts)).unwrap();
    assert_eq!((fs::metadata(&receipt).unwrap().ino(), fs::read(&receipt).unwrap()), before);
    assert_eq!(observed(true).unwrap(), Idle);
    for marker in [files::release_origin::ACTIVATION_STAGE, files::release_origin::ACTIVATION,
        files::release_origin::RUNNING_STAGE, files::release_origin::RUNNING,
        files::release_origin::FINALIZING_STAGE, files::release_origin::FINALIZING] {
        let marker = f.installation().join(marker);
        fs::write(&marker, b"fixture").unwrap();
        assert_eq!(due().unwrap(), Idle);
        fs::remove_file(marker).unwrap();
    }
    fs::write(&path, b"different").unwrap();
    assert_eq!(due().unwrap(), Admit);
    fs::remove_file(&notice).unwrap();
    assert_eq!(due().unwrap(), Idle);
    std::os::unix::fs::symlink(&path, &notice).unwrap();
    assert!(due().is_err());
    state.close().unwrap();
    installation.close().unwrap();
}
#[test]
#[ignore = "isolated predecessor repair claims both existing enrollment locks without recreating them"]
fn macos_release_import_root_repair_claims_only_existing_exclusive_locks() {
    let f = metadata_fixture();
    let installation = RootDirectory::fixture(&f.installation(), true).unwrap();
    let registration =
        RootDirectory::fixture(&f.installation().join("registration"), true).unwrap();
    let claim = || files::InheritedLocks::claim_existing(&installation, &registration, &|| Ok(()));
    let source = f.source().unwrap();
    assert!(claim().is_err());
    source.finish().unwrap();
    let locks = claim().unwrap();
    locks.check(&installation, &registration).unwrap();
    assert!(f.source().is_err());
    drop(locks);
    f.source().unwrap().finish().unwrap();
    let lock = f.installation().join("registration/state.lock");
    fs::remove_file(&lock).unwrap();
    assert!(claim().is_err());
    assert!(!lock.exists());
    registration.close().unwrap();
    installation.close().unwrap();
}

fn import_release(f:&Fixture,parts:files::release_store::Parts,bytes:Vec<u8>,observe:impl Fn()->Result<(Account,String)>)->Result<()>{
    release_import::perform(f.source()?,PacketMemory{bytes:std::io::Cursor::new(bytes),chunk:37},observe,|_|Ok(()),|_,_|Ok(StageObservation{parts}))
}
#[test]#[ignore="isolated real import then mandatory-receipt staging preserves current state"]
fn macos_release_import_root_complete_stream_then_stage(){
    let(f,parts,_,packet,_)=import_fixture();let paths=[f.path().join("runtime.json"),f.installation().join(dq::CURRENT),f.installation().join(dq::MARKER)];let old=paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap();
    import_release(&f,parts,packet,||Ok((ACCOUNT,MACHINE.into()))).unwrap();stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    assert!(f.installation().join("release-transition.imported.json").exists());assert!(f.installation().join("release-transition.staged.json").exists());assert_eq!(old,paths.iter().map(fs::read).collect::<std::io::Result<Vec<_>>>().unwrap());
}
#[test]#[ignore="isolated malformed header and signed-byte mismatch have no source effects"]
fn macos_release_import_root_bad_header_precedes_creation(){
    let(f,parts,operation,packet,_)=import_fixture();let mut cases=vec![packet[..31].to_vec()];
    // The old layout declared only 60 files. It cannot describe the current payload.
    let mut legacy=packet.clone();legacy[24..28].copy_from_slice(&60u32.to_be_bytes());cases.push(legacy);
    for index in [0,8,24,28,32,40]{let mut bad=packet.clone();bad[index]^=1;cases.push(bad);}
    for bytes in cases{assert!(import_release(&f,parts,bytes,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.installation().join("release-source").join(operation.to_string()).exists());assert!(!f.installation().join("release-transition.imported.json").exists());}
}
#[test]#[ignore="isolated packet body hash EOF and trailing bytes are mandatory"]
fn macos_release_import_root_body_and_eof_cannot_be_omitted(){
    for kind in 0..3{let(f,parts,_,mut bytes,_)=import_fixture();if kind==0{bytes.pop();}else if kind==1{bytes[release_packet::HEADER_BYTES]^=1;}else{bytes.push(0);}
        assert!(import_release(&f,parts,bytes,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(!f.installation().join("release-transition.imported.json").exists());assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());
    }
}
#[test]#[ignore="isolated complete import retry checks the entire new stream without replacement"]
fn macos_release_import_root_retry_rechecks_payload_and_eof(){
    let(f,parts,_,packet,_)=import_fixture();import_release(&f,parts,packet.clone(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    let path=f.installation().join("release-transition.imported.json");let original=(fs::metadata(&path).unwrap().ino(),fs::read(&path).unwrap());
    for kind in 0..3{let mut bad=packet.clone();if kind==0{bad.pop();}else if kind==1{bad[release_packet::HEADER_BYTES]^=1;}else{bad.push(0);}
        assert!(import_release(&f,parts,bad,||Ok((ACCOUNT,MACHINE.into()))).is_err(),"IMPORT_RETRY_REQUIRES_PAYLOAD_AND_EOF");assert_eq!((fs::metadata(&path).unwrap().ino(),fs::read(&path).unwrap()),original);
    }
    import_release(&f,parts,packet,||Ok((ACCOUNT,MACHINE.into()))).unwrap();assert_eq!(fs::metadata(path).unwrap().ino(),original.0);
}
#[test]#[ignore="isolated native refusal leaves an unacknowledged private tree"]
fn macos_release_import_root_native_refusal_cannot_stage(){
    let(f,parts,operation,packet,_)=import_fixture();
    assert!(release_import::perform::<_,StageObservation>(f.source().unwrap(),PacketMemory{bytes:std::io::Cursor::new(packet.clone()),chunk:101},||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|Err(refused())).is_err());
    assert!(f.installation().join("release-source").join(operation.to_string()).exists());assert!(!f.installation().join("release-transition.imported.json").exists());
    assert!(import_release(&f,parts,packet,||Ok((ACCOUNT,MACHINE.into()))).is_err());assert!(stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).is_err());
}
#[test]#[ignore="isolated original imported receipt survives the final observer"]
fn macos_release_import_root_original_receipt_is_retained(){
    let(f,parts,_,packet,_)=import_fixture();let path=f.installation().join("release-transition.imported.json");let changed=std::cell::Cell::new(false);
    assert!(import_release(&f,parts,packet,||{if path.exists()&&!changed.replace(true){replace_root_record(&path);}Ok((ACCOUNT,MACHINE.into()))}).is_err(),"IMPORT_RECEIPT_MUST_SURVIVE_OBSERVER");assert!(changed.get());
}
#[test]#[ignore="isolated original source descriptors survive final observer"]
fn macos_release_import_root_original_tree_is_retained(){
    let(f,parts,operation,packet,_)=import_fixture();let receipt=f.installation().join("release-transition.imported.json");let changed=std::cell::Cell::new(false);let name=if crate::extension_update::EDITION=="community"{"milvago-browser-agent"}else{"milvago-commercial-bridge"};
    assert!(import_release(&f,parts,packet,||{if receipt.exists()&&!changed.replace(true){replace_root_record(&f.installation().join("release-source").join(operation.to_string()).join(name));}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed.get());
}
#[test]#[ignore="isolated source and receipt inherit Root group under egid80"]
fn macos_release_import_root_nonzero_gid_is_normalized(){
    struct Restore(libc::gid_t);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setegid(self.0)},0);}}
    let(f,parts,operation,packet,_)=import_fixture();let restore=Restore(unsafe{libc::getegid()});assert_eq!(unsafe{libc::setegid(80)},0);
    import_release(&f,parts,packet.clone(),||Ok((ACCOUNT,MACHINE.into()))).unwrap();
    for path in [f.installation().join("release-source").join(operation.to_string()),f.installation().join("release-transition.imported.json")]{assert_eq!(fs::metadata(path).unwrap().gid(),0);}
    import_release(&f,parts,packet,||Ok((ACCOUNT,MACHINE.into()))).unwrap();drop(restore);
}
#[test]#[ignore="isolated file-size bound is checked before importer creates source"]
fn macos_release_import_root_file_limit_precedes_creation(){
    struct Restore(libc::rlimit);impl Drop for Restore{fn drop(&mut self){assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&self.0)},0);}}
    let(f,parts,operation,packet,_)=import_fixture();let source=f.source().unwrap();let mut original=libc::rlimit{rlim_cur:0,rlim_max:0};assert_eq!(unsafe{libc::getrlimit(libc::RLIMIT_FSIZE,&mut original)},0);let restore=Restore(original);
    assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_FSIZE,&libc::rlimit{rlim_cur:32,rlim_max:original.rlim_max})},0);
    assert!(release_import::perform(source,PacketMemory{bytes:std::io::Cursor::new(packet),chunk:4096},||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|Ok(StageObservation{parts})).is_err());drop(restore);
    assert!(!f.installation().join("release-source").join(operation.to_string()).exists());
}
#[test]#[ignore="isolated packet enforces file ordering capacity and complete EOF"]
fn macos_release_import_root_packet_contract_is_closed(){
    let(_,_,operation,bytes,_)=import_fixture();let mut packet=release_packet::Packet::open(PacketMemory{bytes:std::io::Cursor::new(bytes),chunk:7},operation,&||Ok(())).unwrap();
    assert!(packet.read_part(1,0,&mut[0],&||Ok(())).is_err());assert!(packet.read_part(0,1,&mut[0],&||Ok(())).is_err());assert!(packet.read_part(0,0,&mut[],&||Ok(())).is_err());assert!(packet.read_part(0,0,&mut vec![0;65537],&||Ok(())).is_err());assert!(packet.finish(&||Ok(())).is_err());packet.verify_payload(&||Ok(())).unwrap();assert!(packet.finish(&||Ok(())).is_err());packet.close().unwrap();
}
#[test]#[ignore="isolated real Python packer interoperates with bounded FD import and staging"]
fn macos_release_import_root_packer_interoperates(){
    use std::os::fd::AsRawFd;
    let(f,parts,operation,expected,candidate)=import_fixture();let output=f.installation().join("transfer.bin");
    let status=std::process::Command::new("/usr/bin/python3").args(["-I","-B"]).arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pack-macos-release.py"))
        .arg("--source").arg(&candidate).arg("--operation").arg(operation.to_string()).arg("--edition").arg(crate::extension_update::EDITION)
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",f.path()).env("TMPDIR",f.path()).stdin(std::process::Stdio::null()).stdout(fs::File::create(&output).unwrap()).stderr(std::process::Stdio::null()).status().unwrap();
    assert!(status.success());assert_eq!(fs::read(&output).unwrap(),expected);
    let source=f.source().unwrap();let file=fs::File::open(output).unwrap();let reader=release_packet::Fd::new(file.as_raw_fd(),source.started+std::time::Duration::from_secs(30)).unwrap();
    release_import::perform(source,reader,||Ok((ACCOUNT,MACHINE.into())),|_|Ok(()),|_,_|Ok(StageObservation{parts})).unwrap();stage_release(&f,parts,||Ok((ACCOUNT,MACHINE.into()))).unwrap();
}
#[test]#[ignore="isolated packet producer refuses foreign inventory before emitting a header"]
fn macos_release_import_root_packer_refuses_extra_file(){
    let(f,_,operation,_,candidate)=import_fixture();fs::write(candidate.join("extra"),b"private-marker").unwrap();let output=f.installation().join("refused-transfer.bin");
    let status=std::process::Command::new("/usr/bin/python3").args(["-I","-B"]).arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pack-macos-release.py"))
        .arg("--source").arg(candidate).arg("--operation").arg(operation.to_string()).arg("--edition").arg(crate::extension_update::EDITION)
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",f.path()).env("TMPDIR",f.path()).stdin(std::process::Stdio::null()).stdout(fs::File::create(&output).unwrap()).stderr(std::process::Stdio::null()).status().unwrap();
    assert_eq!(status.code(),Some(2));assert_eq!(fs::metadata(output).unwrap().len(),0);
}
#[test]#[ignore="isolated packer refuses a retained subtree detached from its original name"]
fn macos_release_import_root_packer_refuses_replaced_directory(){
    let(f,_,operation,_,candidate)=import_fixture();let output=f.installation().join("replaced-directory-transfer.bin");
    let replace=r#"import os,runpy,shutil,sys
from pathlib import Path
script=sys.argv.pop(1)
source=Path(sys.argv[sys.argv.index('--source')+1])
write=os.write
changed=False
def replace_on_header(fd,data):
    global changed
    if not changed and bytes(data[:8])==b'MLVRLS02':
        changed=True
        moved=source.parent/'detached-review'
        os.rename(source/'Milvago Review.app',moved)
        shutil.copytree(moved,source/'Milvago Review.app')
    return write(fd,data)
os.write=replace_on_header
runpy.run_path(script,run_name='__main__')
"#;
    let status=std::process::Command::new("/usr/bin/python3").args(["-I","-B","-c",replace]).arg(std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/pack-macos-release.py"))
        .arg("--source").arg(&candidate).arg("--operation").arg(operation.to_string()).arg("--edition").arg(crate::extension_update::EDITION)
        .env_clear().env("PATH","/usr/bin:/bin").env("HOME",f.path()).env("TMPDIR",f.path()).stdin(std::process::Stdio::null()).stdout(fs::File::create(&output).unwrap()).stderr(std::process::Stdio::null()).status().unwrap();
    assert_eq!(status.code(),Some(2),"PACKER_RETAINS_NAMED_DIRECTORIES");assert!(f.installation().join("detached-review").is_dir());
}

#[test]
#[ignore = "isolated legacy and volume receipts retain their original format on retry"]
fn macos_release_root_reopens_both_tree_witness_formats() {
    use files::release_store::{Tree, WitnessFormat};
    assert_eq!(WitnessFormat::for_writer(env!("CARGO_PKG_VERSION")), WitnessFormat::Volume);
    assert_eq!(WitnessFormat::for_writer("0.0.0"), WitnessFormat::Legacy);
    assert!(WitnessFormat::from_schema(0).is_err());
    assert!(WitnessFormat::from_schema(u32::MAX).is_err());
    for format in [WitnessFormat::Legacy, WitnessFormat::Volume] {
        let (f, parts, operation) = release_store_fixture();
        let source = f.source().unwrap();
        let admitted = release_transition::Admission::open(&source).unwrap();
        let input = Tree::incoming(&source.installation, operation, release_store_layout(&source, parts), &|| Ok(())).unwrap();
        let receipt = f.installation().join("release-transition.imported.json");
        if format == WitnessFormat::Legacy {
            fs::remove_file(&receipt).unwrap();
            release_import::fixture_legacy_import(&source, &admitted, &input).unwrap();
        }
        let legacy = input.receipt_witness(WitnessFormat::Legacy).unwrap();
        let volume = input.receipt_witness(WitnessFormat::Volume).unwrap();
        assert_ne!(legacy, volume);
        let reopened = release_import::Imported::open(&source, &admitted, &input).unwrap();
        assert_eq!(reopened.format, format);
        reopened.close().unwrap();
        input.close().unwrap();
        admitted.close().unwrap();
        source.finish().unwrap();
        let original = fs::read(&receipt).unwrap();
        prepare_executable(&f, parts).unwrap();
        prepare_executable(&f, parts).unwrap();
        for name in ["release-transition.imported.json", "release-transition.staged.json", release_executable::RECEIPT] {
            let bytes = fs::read(f.installation().join(name)).unwrap();
            assert_eq!(serde_json::from_slice::<serde_json::Value>(&bytes).unwrap()["schema"], format as u32);
        }
        let other = if format == WitnessFormat::Legacy { 2 } else { 1 };
        let altered = String::from_utf8(original).unwrap().replacen(
            &format!("\"schema\":{}", format as u32), &format!("\"schema\":{other}"), 1);
        fs::write(&receipt, &altered).unwrap();
        assert!(prepare_executable(&f, parts).is_err());
        assert_eq!(fs::read(&receipt).unwrap(), altered.as_bytes());
    }
}
