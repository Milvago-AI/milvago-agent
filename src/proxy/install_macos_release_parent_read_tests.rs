// Actual signed future requirements and protected objects. These are read data,
// not a native worker, service readiness, parent authentication or clock permit.
fn parent_read_fixture()->(Fixture,runtime::SuccessorRequirements,uuid::Uuid){
    let(f,_)=parent_retirement_fixture();let source=f.source().unwrap();let admission=release_transition::Admission::open(&source).unwrap();let(operation,expected)=admission.parent_requirements(&source).unwrap();
    let bytes=expected.runtime().to_vec();assert_ne!(expected.prospective().unwrap().version_for(&bytes).unwrap(),env!("CARGO_PKG_VERSION"));let fence=release_runtime::fence_bytes(operation,[17;32],expected.previous(),expected.commitment()).unwrap();
    admission.close().unwrap();source.finish().unwrap();fs::write(f.path().join("runtime.json"),bytes).unwrap();let path=f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION);fs::write(&path,fence).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(0o644)).unwrap();(f,expected,operation)
}
fn parent_read_directory(f:&Fixture)->crate::protected_unix::Directory{crate::protected_unix::Directory::open(f.path(),0,false).unwrap()}
fn parent_read_facts(runtime:[u8;32])->crate::proxy::service_check::Facts{
    crate::proxy::service_check::Facts{uid:1000,gid:1001,user:uuid::Uuid::from_bytes([1;16]),group:uuid::Uuid::from_bytes([2;16]),directory:crate::macos_file_identity::PersistentIdentity{volume:[17;16],inode:2},anchor:[3;32],runtime,machine:[5;32],installation:[6;32],authority:[7;32],policy:[8;32],catalogue:[9;32],generation:0,scope:[10;32],tls:None}
}
#[test]#[ignore="isolated sealed future snapshot is data only and keeps the ordinary compiler-version loader strict"]
fn macos_parent_read_root_future_snapshot_preserves_actual_objects(){
    use crate::proxy::service_release_read::{Snapshot,ProspectiveSnapshot};let(f,expected,operation)=parent_read_fixture();let base=parent_read_directory(&f);let future=expected.prospective().unwrap();let before=parent_jobs_fds(&f);let paths=[f.path().join("runtime.json"),f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION)];let original=paths.each_ref().map(|p|(fs::metadata(p).unwrap().ino(),fs::read(p).unwrap()));
    assert!(Snapshot::capture(&base).is_err());let value=ProspectiveSnapshot::capture(&base,&future,operation).unwrap();value.check(&base,&future,operation).unwrap();assert_eq!(value.mutation_context(),(operation,expected.previous(),expected.commitment()));assert_eq!(value.runtime_digest(),crate::proxy::service_check::public_digest(expected.runtime()));assert_ne!(value.commitment().unwrap(),[0;32]);assert_eq!(parent_jobs_fds(&f),before);
    for(path,(node,bytes))in paths.iter().zip(original){assert_eq!(fs::metadata(path).unwrap().ino(),node);assert_eq!(fs::read(path).unwrap(),bytes);}base.close().unwrap();
}
#[test]#[ignore="isolated actual fence must match both sealed release commitments and the original operation"]
fn macos_parent_read_root_future_snapshot_rejects_foreign_fence_context(){
    use crate::proxy::service_release_read::ProspectiveSnapshot;
    for role in 0..4{let(f,expected,operation)=parent_read_fixture();let base=parent_read_directory(&f);let future=expected.prospective().unwrap();
        let(mut op,mut previous,mut current)=(operation,expected.previous(),expected.commitment());let wanted=if role==0{uuid::Uuid::new_v4()}else{operation};match role{1=>op=uuid::Uuid::new_v4(),2=>previous[0]^=1,3=>current[0]^=1,_=>{}}
        fs::write(f.path().join(crate::proxy::service_launchd::RELEASE_MUTATION),release_runtime::fence_bytes(op,[17;32],previous,current).unwrap()).unwrap();assert!(ProspectiveSnapshot::capture(&base,&future,wanted).is_err());base.close().unwrap();
    }
}
#[test]#[ignore="isolated same-byte replacement and in-place mutation cannot replace captured future objects"]
fn macos_parent_read_root_future_snapshot_rejects_changed_nodes(){
    use crate::proxy::service_release_read::ProspectiveSnapshot;
    for runtime in [false,true]{for replace in [false,true]{let(f,expected,operation)=parent_read_fixture();let base=parent_read_directory(&f);let future=expected.prospective().unwrap();let value=ProspectiveSnapshot::capture(&base,&future,operation).unwrap();let path=f.path().join(if runtime{"runtime.json"}else{crate::proxy::service_launchd::RELEASE_MUTATION});let before=parent_jobs_fds(&f);
        if replace{retire_replace(&path);}else{let mut bytes=fs::read(&path).unwrap();bytes.push(b' ');fs::write(&path,bytes).unwrap();}let node=fs::metadata(&path).unwrap().ino();assert!(value.check(&base,&future,operation).is_err());assert_eq!(parent_jobs_fds(&f),before);assert_eq!(fs::metadata(&path).unwrap().ino(),node);base.close().unwrap();
    }}
}
#[test]#[ignore="isolated foreign directory, new marker, PNG, symlink and FIFO future records fail without repair"]
fn macos_parent_read_root_future_snapshot_preserves_hostile_objects(){
    use crate::proxy::service_release_read::ProspectiveSnapshot;
    for kind in 0..5{let(f,expected,operation)=parent_read_fixture();let base=parent_read_directory(&f);let future=expected.prospective().unwrap();let value=ProspectiveSnapshot::capture(&base,&future,operation).unwrap();let path=f.path().join(if kind==0{crate::proxy::service_launchd::RETIREMENT}else{"runtime.json"});
        match kind{0=>{fs::write(&path,b"new marker").unwrap();fs::set_permissions(&path,fs::Permissions::from_mode(0o644)).unwrap();},1=>fs::write(&path,b"\x89PNG\r\n").unwrap(),2=>{fs::remove_file(&path).unwrap();symlink("absent",&path).unwrap();},3=>{fs::remove_file(&path).unwrap();let name=std::ffi::CString::new(path.to_str().unwrap()).unwrap();assert_eq!(unsafe{libc::mkfifo(name.as_ptr(),0o644)},0);},_=>{let(_other,other_expected,other_operation)=parent_read_fixture();let other=parent_read_directory(&_other);assert!(value.check(&other,&other_expected.prospective().unwrap(),other_operation).is_err());other.close().unwrap();base.close().unwrap();continue;}}
        let before=parent_jobs_fds(&f);let node=fs::symlink_metadata(&path).unwrap();assert!(value.check(&base,&future,operation).is_err());assert_eq!(parent_jobs_fds(&f),before);let after=fs::symlink_metadata(&path).unwrap();assert_eq!((after.ino(),after.mode(),after.len()),(node.ino(),node.mode(),node.len()));base.close().unwrap();
    }
}
#[test]#[ignore="isolated old-parent exchange derives exact actual future snapshot context and rejects ordinary purposes"]
fn macos_parent_read_root_parent_request_binds_actual_future_snapshot(){
    use crate::proxy::{service_release_read::ProspectiveSnapshot,service_check::{ParentReleaseRequest,Request,ReleaseRequest}};let(f,expected,operation)=parent_read_fixture();let base=parent_read_directory(&f);let future=expected.prospective().unwrap();let value=ProspectiveSnapshot::capture(&base,&future,operation).unwrap();
    let facts=parent_read_facts(value.runtime_digest());let request=ParentReleaseRequest::new(facts.clone(),&value,123456789).unwrap();request.check_prospective_snapshot(&value).unwrap();assert_eq!(request.mutation_context(),value.mutation_context());assert_eq!(request.expected(),&facts);let bytes=request.bytes().unwrap();let parsed=ParentReleaseRequest::parse(&bytes).unwrap();parsed.check_prospective_snapshot(&value).unwrap();assert_eq!(parsed.original_end(),123456789);assert!(Request::parse(&bytes).is_err());assert!(ReleaseRequest::parse(&bytes).is_err());
    let mut wrong=facts;wrong.runtime[0]^=1;assert!(ParentReleaseRequest::new(wrong,&value,123456789).is_err());for end in [0,u64::MAX]{assert!(ParentReleaseRequest::new(parent_read_facts(value.runtime_digest()),&value,end).is_err());}base.close().unwrap();
}
#[test]#[ignore="isolated a fresh snapshot cannot silently replace the request's original captured physical objects"]
fn macos_parent_read_root_parent_request_never_adopts_a_fresh_snapshot(){
    use crate::proxy::{service_release_read::ProspectiveSnapshot,service_check::ParentReleaseRequest};let(f,expected,operation)=parent_read_fixture();let base=parent_read_directory(&f);let future=expected.prospective().unwrap();let value=ProspectiveSnapshot::capture(&base,&future,operation).unwrap();let request=ParentReleaseRequest::new(parent_read_facts(value.runtime_digest()),&value,123456789).unwrap();retire_replace(&f.path().join("runtime.json"));assert!(value.check(&base,&future,operation).is_err());
    let new=ProspectiveSnapshot::capture(&base,&future,operation).unwrap();assert_ne!(new.commitment().unwrap(),value.commitment().unwrap());assert!(request.check_prospective_snapshot(&new).is_err());base.close().unwrap();
}
