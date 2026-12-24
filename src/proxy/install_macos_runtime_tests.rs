use super::*;
use super::super::files::{self,Fault};
use std::{fs,os::unix::fs::{PermissionsExt,MetadataExt,symlink},path::{Path,PathBuf}};
use ed25519_dalek::{Signer,SigningKey};
use serde_json::{Value,json};
const ACCOUNT:Account=Account{uid:1000,gid:1001,user_record:uuid::Uuid::from_bytes([17;16]),group_record:uuid::Uuid::from_bytes([18;16])};
const MACHINE:&str="macos|ab123456-1234-4321-abcd-0123456789ab";
struct Fixture{root:tempfile::TempDir,request:Vec<u8>,account:Account,machine:String,prepared_public:Option<PathBuf>}
impl Fixture{
    fn new()->Self{
        assert_eq!(unsafe{libc::getuid()},0);assert_eq!(unsafe{libc::geteuid()},0);
        let root=tempfile::tempdir_in(std::env::var_os("TMPDIR").expect("isolated TMPDIR")).unwrap();
        let runtime=json!({"schema":2,"edition":crate::extension_update::EDITION,"release":env!("CARGO_PKG_VERSION"),"team_id":"AAAAAAAAAA","service_uid":ACCOUNT.uid,"agent":{"cdhashes":["07".repeat(20)]},"helpers":{"verifier":{"cdhashes":["08".repeat(20)]},"review":{"cdhashes":["09".repeat(20)]},"flow":{"cdhashes":["0a".repeat(20)]}}});
        let request=release::fixture_request(&serde_json::to_vec(&runtime).unwrap()).unwrap();let f=Self{root,request,account:ACCOUNT,machine:MACHINE.into(),prepared_public:None};
        for(path,mode)in[(f.public(),0o755),(f.installation(),0o700),(f.registration(),0o700)]{fs::create_dir(&path).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();}f
    }
    fn public(&self)->PathBuf{self.prepared_public.clone().unwrap_or_else(||self.root.path().join("public"))}
    fn installation(&self)->PathBuf{self.public().join("installation")}
    fn registration(&self)->PathBuf{self.installation().join("registration")}
    fn intent(&self)->PathBuf{self.installation().join("runtime-bootstrap.json")}
    fn runtime(&self)->PathBuf{self.public().join("runtime.json")}
    fn pending(&self)->PathBuf{self.public().join(".runtime.pending")}
    fn release(&self)->VerifiedRuntimeRelease{VerifiedRuntimeRelease::verify(&self.request).unwrap()}
    fn expected(&self)->Vec<u8>{self.release().runtime(self.account.uid).unwrap()}
    fn write(&self,path:&Path,bytes:&[u8],mode:u32){fs::write(path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();}
    fn write_intent(&self){self.write(&self.intent(),&intent(&self.release(),self.account,&self.machine).unwrap(),0o600);}
    fn context(&self)->Result<Context>{Context::load(RootDirectory::fixture(&self.public(),false)?,RootDirectory::fixture(&self.installation(),true)?,RootDirectory::fixture(&self.registration(),true)?,&self.request,self.account,self.machine.clone())}
    fn run(&self)->Result<()>{self.run_with(||Ok((self.account,self.machine.clone())))}
    fn run_with(&self,observe:impl FnMut()->Result<(Account,String)>)->Result<()>{self.context().and_then(|c|perform(c,observe)).map_err(|_|refused())}
    fn change_manifest(&mut self,change:impl FnOnce(&mut Value)){
        let mut input:Value=serde_json::from_slice(&self.request).unwrap();let payload=STANDARD.decode(input["release_manifest"]["payload"].as_str().unwrap()).unwrap();let mut v:Value=serde_json::from_slice(&payload).unwrap();change(&mut v);
        let payload=serde_json::to_vec(&v).unwrap();let key=SigningKey::from_bytes(&[42;32]);let mut message=if v["schema"]==2{b"milvago.macos-runtime-release.v2\0".to_vec()}else{b"milvago.macos-runtime-release.v1\0".to_vec()};message.extend_from_slice(&payload);input["release_manifest"]["payload"]=json!(STANDARD.encode(payload));input["release_manifest"]["signature"]=json!(STANDARD.encode(key.sign(&message).to_bytes()));self.request=serde_json::to_vec(&input).unwrap();
    }
    fn application_v2(&mut self){self.change_manifest(|v|{v["schema"]=json!(2);v["architectures"]=json!(["aarch64-apple-darwin"]);v["agent_cdhashes"]=json!(["07".repeat(20),"0b".repeat(20)]);
        v["application"]=json!({"app":{"bytes":32768,"sha256":"0c".repeat(32),"cdhashes":["0c".repeat(20)]},"safari":{"bytes":16384,"sha256":"0d".repeat(32),"cdhashes":["0d".repeat(20)]}});});}
    fn no_enrollment(&self){assert!(!self.public().join("anchor.json").exists());assert!(!self.public().join("state").exists());assert!(!self.installation().join("provision.json").exists());assert!(!self.installation().join("root-enrollment.intent.json").exists());assert_eq!(fs::read_dir(self.registration()).unwrap().count(),0);}
}

struct CreationDirectory { account:Option<Account>, present:account_create::Presence, fail_user:bool }
impl account_create::Backend for &mut CreationDirectory {
    fn inspect(&mut self,account:Account)->Result<account_create::Presence>{
        if self.account.is_some_and(|expected|expected!=account){return Err("fixture foreign account".into());}Ok(self.present)
    }
    fn create_group(&mut self,account:Account)->Result<()>{
        assert_eq!(self.present,account_create::Presence::Empty);self.account=Some(account);self.present=account_create::Presence::Group;Ok(())
    }
    fn create_user(&mut self,account:Account)->Result<()>{
        assert_eq!(self.present,account_create::Presence::Group);assert!(self.account==Some(account));self.present=account_create::Presence::Complete;
        if self.fail_user{return Err("fixture uncertain native user result".into());}Ok(())
    }
}
fn creation_record(f:&Fixture,name:&str)->PathBuf{f.installation().join(format!("service-account.{name}.json"))}
fn create_account(f:&mut Fixture,fail_user:bool)->Result<()>{
    // Only native directory mutation is substituted. Both real producers and
    // their Root filesystem records participate in the resulting chain.
    let mut directory=CreationDirectory{account:None,present:account_create::Presence::Empty,fail_user};
    let context=account_create::Context::load(RootDirectory::strict_fixture(&f.public(),false)?,RootDirectory::strict_fixture(&f.installation(),true)?,f.machine.clone(),Instant::now())?;
    let request=account_create::Request::parse(br#"{"schema":1,"uid":1000,"gid":1001}"#)?;
    let result=account_create::perform(context,&request,&mut directory,||Ok(f.machine.clone()));
    f.account=directory.account.expect("creator must pass its journaled account to the native stand-in");result
}
fn created_fixture()->Fixture{let mut f=Fixture::new();create_account(&mut f,false).unwrap();f}
fn no_runtime(f:&Fixture){assert!(!f.intent().exists()&&!f.runtime().exists()&&!f.pending().exists());}

fn predecessor_fixture()->(Fixture,Vec<u8>,Vec<u8>){
    let mut f=Fixture::new();f.application_v2();let current=f.request.clone();f.change_manifest(|v|v["release"]=json!("0.0.0"));
    let(previous,_)=VerifiedRuntimeRelease::predecessor(&f.request,&current).unwrap().parts();let runtime=previous.runtime(f.account.uid).unwrap();
    f.write(&f.intent(),&intent(&previous,f.account,&f.machine).unwrap(),0o600);f.write(&f.runtime(),&runtime,0o644);(f,current,runtime)
}
#[test]#[ignore="isolated historical pins require the paired Root binding while ordinary readers stay strict"]
fn macos_release_successor_binding_old_runtime_is_available_only_to_retained_root(){
    let(f,current,runtime)=predecessor_fixture();let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let public=RootDirectory::fixture(&f.public(),false).unwrap();
    assert!(Binding::load(&installation,&runtime,f.account,&f.machine).is_err());assert!(crate::proxy::runtime::read_client(public.directory()).is_err());
    let predecessor=Predecessor::open(&installation,&current).unwrap();let binding=predecessor.bind(&installation,&runtime,f.account,&f.machine).unwrap();
    assert_eq!(binding.version(),"0.0.0");assert_eq!(binding.client(public.directory()).unwrap().service_uid(),f.account.uid);
    let mut changed:Value=serde_json::from_slice(&runtime).unwrap();changed["service_uid"]=json!(f.account.uid+1);f.write(&f.runtime(),&serde_json::to_vec(&changed).unwrap(),0o644);
    assert!(binding.client(public.directory()).is_err());assert!(crate::proxy::runtime::read_client(public.directory()).is_err());binding.close().unwrap();
}
#[test]#[ignore="isolated paired predecessor preserves canonical account machine runtime and original intent"]
fn macos_release_successor_binding_refuses_changed_context_and_original_record(){
    for fault in ["account","machine","runtime","intent"]{
        let(f,current,runtime)=predecessor_fixture();let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let predecessor=Predecessor::open(&installation,&current).unwrap();
        let mut account=f.account;let mut machine=f.machine.clone();let mut bytes=runtime.clone();
        match fault{
            "account"=>account.uid+=1,"machine"=>machine="macos|ab123456-1234-4321-abcd-0123456789ac".into(),"runtime"=>bytes.push(b' '),
            _=>{let old=fs::read(f.intent()).unwrap();fs::remove_file(f.intent()).unwrap();f.write(&f.intent(),&old,0o600);},
        }
        assert!(predecessor.bind(&installation,&bytes,account,&machine).is_err(),"{fault}");
    }
}
#[test]#[ignore="isolated predecessor job commitments retain the authenticated historical release"]
fn macos_release_successor_binding_jobs_preserve_old_release_and_current_recipe(){
    let(f,current,runtime)=predecessor_fixture();let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let public=RootDirectory::fixture(&f.public(),false).unwrap();
    let binding=Predecessor::open(&installation,&current).unwrap().bind(&installation,&runtime,f.account,&f.machine).unwrap();
    let pins=binding.client(public.directory()).unwrap();let jobs=binding.service_jobs(public.directory()).unwrap();let team="AAAAAAAAAA";
    let reopened=binding.reopen(&installation,&runtime).unwrap();
    assert_eq!(reopened.service_jobs(public.directory()).unwrap().commitment(),jobs.commitment());
    assert_eq!(reopened.release_commitment(),binding.release_commitment());
    assert!(binding.reopen(&installation,b"{}").is_err());
    reopened.close().unwrap();
    let expected=crate::proxy::policy::digest(b"milvago.macos.service-jobs-context.v1",&[&pins.digest(),team.as_bytes(),&f.account.uid.to_be_bytes(),&f.account.gid.to_be_bytes(),crate::extension_update::EDITION.as_bytes(),b"0.0.0"]);
    assert_eq!(jobs.context(),expected);
    let ordinary=crate::proxy::service_jobs::Bundle::new(pins.digest(),team,f.account.uid,f.account.gid).unwrap();assert_ne!(jobs.context(),ordinary.context());assert_ne!(jobs.commitment(),ordinary.commitment());
    assert_eq!(jobs.files().collect::<Vec<_>>(),ordinary.files().collect::<Vec<_>>());binding.close().unwrap();
    let mut f=Fixture::new();f.application_v2();f.write_intent();let runtime=f.expected();f.write(&f.runtime(),&runtime,0o644);
    let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let public=RootDirectory::fixture(&f.public(),false).unwrap();let binding=Binding::load(&installation,&runtime,f.account,&f.machine).unwrap();
    let pins=binding.client(public.directory()).unwrap();let jobs=binding.service_jobs(public.directory()).unwrap();let ordinary=crate::proxy::service_jobs::Bundle::new(pins.digest(),team,f.account.uid,f.account.gid).unwrap();
    assert_eq!(jobs.context(),ordinary.context());assert_eq!(jobs.commitment(),ordinary.commitment());binding.close().unwrap();
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_binds_actual_producer_journals(){
    let mut f=created_fixture();f.application_v2();
    let originals=["intent","complete"].map(|name|{let p=creation_record(&f,name);(fs::metadata(&p).unwrap().ino(),fs::read(p).unwrap())});
    f.run().unwrap();let bytes=fs::read(f.intent()).unwrap();let value:Value=serde_json::from_slice(&bytes).unwrap();assert_eq!(value["schema"],2);
    let root=RootDirectory::fixture(&f.installation(),true).unwrap();let evidence=account_create::Evidence::capture(&root,f.account,&f.machine).unwrap();
    assert_eq!(value["account_creation"],serde_json::json!(evidence.witnesses().unwrap()));evidence.close().unwrap();
    let binding=Binding::load(&root,&f.expected(),f.account,&f.machine).unwrap();binding.check(&root,&f.expected(),f.account,&f.machine).unwrap();binding.close().unwrap();root.close().unwrap();
    let inode=fs::metadata(f.intent()).unwrap().ino();f.run().unwrap();assert_eq!(fs::read(f.intent()).unwrap(),bytes);assert_eq!(fs::metadata(f.intent()).unwrap().ino(),inode);
    for(name,expected)in ["intent","complete"].into_iter().zip(originals){let p=creation_record(&f,name);assert_eq!((fs::metadata(&p).unwrap().ino(),fs::read(p).unwrap()),expected);}f.no_enrollment();
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_requires_complete_original_creation(){
    let mut f=Fixture::new();assert!(create_account(&mut f,true).is_err());let before=fs::read(creation_record(&f,"intent")).unwrap();
    assert!(f.run().is_err());no_runtime(&f);assert_eq!(fs::read(creation_record(&f,"intent")).unwrap(),before);
    let g=created_fixture();fs::remove_file(creation_record(&g,"intent")).unwrap();assert!(g.run().is_err());no_runtime(&g);assert!(creation_record(&g,"complete").is_file());
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_refuses_changed_ids_guids_or_machine(){
    for field in 0..5{let mut f=created_fixture();match field{0=>f.account.uid+=1,1=>f.account.gid+=1,
        2=>f.account.user_record=uuid::Uuid::from_bytes([19;16]),3=>f.account.group_record=uuid::Uuid::from_bytes([19;16]),
        _=>f.machine="macos|bb123456-1234-4321-abcd-0123456789ab".into()};assert!(f.run().is_err());no_runtime(&f);}
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_rechecks_both_inodes_after_observers(){
    for name in ["intent","complete"]{let f=created_fixture();let mut replaced=false;
        assert!(f.run_with(||{if !replaced{let p=creation_record(&f,name);let old=p.with_extension("original");fs::rename(&p,&old)?;fs::copy(old,&p)?;replaced=true;}Ok((f.account,f.machine.clone()))}).is_err());
        assert!(replaced);no_runtime(&f);
    }
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_legacy_account_requires_creation_names_absent_after_observers(){
    for name in ["intent","complete"]{let f=Fixture::new();let mut appeared=false;
        assert!(f.run_with(||{if !appeared{f.write(&creation_record(&f,name),b"unexpected journal",0o600);appeared=true;}Ok((f.account,f.machine.clone()))}).is_err());
        assert!(appeared);no_runtime(&f);
    }
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_never_downgrades_missing_or_changed_witnesses(){
    for case in 0..3{let f=created_fixture();f.run().unwrap();let runtime=fs::read(f.runtime()).unwrap();
        match case{
            0=>{for name in ["intent","complete"]{fs::remove_file(creation_record(&f,name)).unwrap();}},
            1=>f.write(&f.intent(),&intent(&f.release(),f.account,&f.machine).unwrap(),0o600),
            _=>{let mut value:Value=serde_json::from_slice(&fs::read(f.intent()).unwrap()).unwrap();value["account_creation"]=serde_json::to_value([[0u8;32];2]).unwrap();f.write(&f.intent(),&serde_json::to_vec(&value).unwrap(),0o600);},
        }
        let root=RootDirectory::fixture(&f.installation(),true).unwrap();assert!(Binding::load(&root,&runtime,f.account,&f.machine).is_err());root.close().unwrap();
        assert!(f.run().is_err());assert_eq!(fs::read(f.runtime()).unwrap(),runtime);
    }
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_binding_retains_both_creation_files(){
    for name in ["intent","complete"]{let f=created_fixture();f.run().unwrap();let root=RootDirectory::fixture(&f.installation(),true).unwrap();
        let binding=Binding::load(&root,&f.expected(),f.account,&f.machine).unwrap();let p=creation_record(&f,name);let old=p.with_extension("original");fs::rename(&p,&old).unwrap();fs::copy(old,p).unwrap();
        assert!(binding.check(&root,&f.expected(),f.account,&f.machine).is_err());binding.close().unwrap();root.close().unwrap();
    }
    let f=Fixture::new();f.run().unwrap();let root=RootDirectory::fixture(&f.installation(),true).unwrap();let binding=Binding::load(&root,&f.expected(),f.account,&f.machine).unwrap();
    f.write(&creation_record(&f,"complete"),b"unexpected late journal",0o600);assert!(binding.check(&root,&f.expected(),f.account,&f.machine).is_err());binding.close().unwrap();root.close().unwrap();
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_resynchronizes_both_before_runtime_intent(){
    for name in ["intent","complete"]{let f=created_fixture();let path=creation_record(&f,name);let before=fs::read(&path).unwrap();let m=fs::metadata(&path).unwrap();files::inject_sync_fault(m.dev(),m.ino());
        assert!(f.run().is_err()&&files::sync_fault_consumed());no_runtime(&f);assert_eq!(fs::read(&path).unwrap(),before);assert_eq!(fs::metadata(&path).unwrap().ino(),m.ino());f.run().unwrap();
    }
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_late_change_preserves_committed_runtime_but_refuses(){
    let f=created_fixture();let mut changed=false;
    assert!(f.run_with(||{if f.runtime().exists()&&!changed{let p=creation_record(&f,"complete");let mut bytes=fs::read(&p)?;bytes.push(b' ');fs::write(p,bytes)?;changed=true;}Ok((f.account,f.machine.clone()))}).is_err());
    assert!(changed&&f.intent().is_file()&&!f.pending().exists());assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());assert!(f.run().is_err());
}

#[test]#[ignore="isolated Root creator to runtime lineage fixture"]
fn macos_runtime_prepare_created_account_retains_original_pre_input_budget(){
    for started in [Instant::now()-Duration::from_secs(30),Instant::now()+Duration::from_secs(30)]{
        let f=Fixture::new();assert!(Context::load_at(RootDirectory::fixture(&f.public(),false).unwrap(),RootDirectory::fixture(&f.installation(),true).unwrap(),RootDirectory::fixture(&f.registration(),true).unwrap(),&f.request,f.account,f.machine.clone(),started).is_err());
        assert!(!f.installation().join("enrollment.lock").exists());no_runtime(&f);
    }
    let f=created_fixture();let context=Context::load_at(RootDirectory::fixture(&f.public(),false).unwrap(),RootDirectory::fixture(&f.installation(),true).unwrap(),RootDirectory::fixture(&f.registration(),true).unwrap(),&f.request,f.account,f.machine.clone(),Instant::now()-Duration::from_secs(29)).unwrap();
    assert!(perform(context,||{std::thread::sleep(Duration::from_millis(1100));Ok((f.account,f.machine.clone()))}).is_err());no_runtime(&f);
}

#[test]#[ignore="isolated Root original runtime lease after filesystem lookup"]
fn macos_runtime_prepare_expiry_after_intent_lookup_creates_no_runtime_record(){
    let mut f=created_fixture();f.change_manifest(|value|value["expires_at"]=json!((milvago_browser_agent::Timestamp::now()+time::Duration::seconds(2)).rfc3339_seconds()));
    f.release().fresh().unwrap();files::inject(Fault::RuntimeIntentLookupExpiryDelay);
    assert!(f.run().is_err()&&files::fault_consumed());no_runtime(&f);
}

#[test]#[ignore="isolated Root original runtime lease before staging creation"]
fn macos_runtime_prepare_expiry_at_staging_lease_creates_no_public_stage(){
    let mut f=created_fixture();f.change_manifest(|value|value["expires_at"]=json!((milvago_browser_agent::Timestamp::now()+time::Duration::seconds(2)).rfc3339_seconds()));
    f.release().fresh().unwrap();files::inject(Fault::RuntimeStageLookupExpiryDelay);
    assert!(f.run().is_err()&&files::fault_consumed());assert!(f.intent().is_file()&&!f.runtime().exists()&&!f.pending().exists());
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_publishes_exact_public_requirements_and_private_binding(){let f=Fixture::new();f.run().unwrap();assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());assert_eq!(fs::metadata(f.runtime()).unwrap().mode()&0o7777,0o644);assert_eq!(fs::metadata(f.intent()).unwrap().mode()&0o7777,0o600);assert!(!f.pending().exists());let private=fs::read(f.intent()).unwrap();assert!(!String::from_utf8(private).unwrap().contains("bootstrap_token"));f.no_enrollment();}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_application_v2_retains_full_request_in_actual_private_binding(){
    let mut f=Fixture::new();f.application_v2();f.run().unwrap();assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());
    let stored:Value=serde_json::from_slice(&fs::read(f.intent()).unwrap()).unwrap();let raw=stored["release_request"].as_str().unwrap().as_bytes();assert_eq!(raw,f.release().encoded().unwrap());
    let input:Value=serde_json::from_slice(raw).unwrap();let payload:Value=serde_json::from_slice(&STANDARD.decode(input["release_manifest"]["payload"].as_str().unwrap()).unwrap()).unwrap();assert_eq!(payload["schema"],2);assert_eq!(payload["application"]["app"]["sha256"],"0c".repeat(32));
    let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let binding=Binding::load(&installation,&f.expected(),ACCOUNT,MACHINE).unwrap();assert_eq!(binding.release.encoded().unwrap(),raw);binding.close().unwrap();installation.close().unwrap();f.no_enrollment();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_application_v2_refuses_other_application_under_identical_runtime(){
    let mut f=Fixture::new();f.application_v2();f.run().unwrap();let public=fs::read(f.runtime()).unwrap();let private=fs::read(f.intent()).unwrap();
    f.change_manifest(|v|v["application"]["app"]["sha256"]=json!("1e".repeat(32)));assert_eq!(f.expected(),public);assert!(f.run().is_err());assert_eq!(fs::read(f.intent()).unwrap(),private);assert_eq!(fs::read(f.runtime()).unwrap(),public);f.no_enrollment();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_uses_the_actual_fresh_directory_producer(){
    let mut f=Fixture::new();fs::set_permissions(f.root.path(),fs::Permissions::from_mode(0o755)).unwrap();
    files::prepare_fixture_directories(f.root.path(),MACHINE).unwrap();f.prepared_public=Some(f.root.path().join("Milvago").join(crate::extension_update::EDITION));
    assert!(!f.intent().exists()&&!f.runtime().exists());f.run().unwrap();assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());
    assert_eq!(fs::metadata(f.intent()).unwrap().mode()&0o7777,0o600);assert_eq!(fs::metadata(f.runtime()).unwrap().mode()&0o7777,0o644);
    files::prepare_fixture_directories(f.root.path(),MACHINE).unwrap();f.run().unwrap();f.no_enrollment();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_identical_retry_keeps_both_published_objects(){let f=Fixture::new();f.run().unwrap();let a=fs::metadata(f.runtime()).unwrap();let b=fs::metadata(f.intent()).unwrap();f.run().unwrap();let c=fs::metadata(f.runtime()).unwrap();let d=fs::metadata(f.intent()).unwrap();assert_eq!((a.dev(),a.ino(),a.mtime(),a.ctime()),(c.dev(),c.ino(),c.mtime(),c.ctime()));assert_eq!((b.dev(),b.ino(),b.mtime(),b.ctime()),(d.dev(),d.ino(),d.mtime(),d.ctime()));f.no_enrollment();}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_never_adopts_public_or_staged_bytes_without_private_intent(){for pending in [false,true]{let f=Fixture::new();let path=if pending{f.pending()}else{f.runtime()};f.write(&path,&f.expected(),0o644);assert!(f.run().is_err());assert!(!f.intent().exists());assert_eq!(fs::read(path).unwrap(),f.expected());f.no_enrollment();}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_expired_intent_cannot_first_publish_but_can_reconcile_exact_final(){let mut f=Fixture::new();f.change_manifest(|v|v["expires_at"]=json!((milvago_browser_agent::Timestamp::now()-time::Duration::hours(1)).rfc3339_seconds()));f.write_intent();assert!(f.run().is_err());assert!(!f.runtime().exists()&&!f.pending().exists());f.write(&f.runtime(),&f.expected(),0o644);f.run().unwrap();assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());f.no_enrollment();}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_first_publication_expiry_after_rename_is_error_then_exact_retry(){
    let mut f=Fixture::new();let expires=(milvago_browser_agent::Timestamp::now()+time::Duration::seconds(2)).rfc3339_seconds();f.change_manifest(|v|v["expires_at"]=json!(expires));let expires=milvago_browser_agent::Timestamp::parse_rfc3339(&expires).unwrap();f.release().fresh().unwrap();let mut calls=0;let mut expired_after_rename=false;
    let result=f.run_with(||{let phase=calls;calls+=1;if phase==5{
        assert!(f.runtime().exists()&&!f.pending().exists());let deadline=Instant::now()+Duration::from_secs(4);
        while milvago_browser_agent::Timestamp::now()<=expires&&Instant::now()<deadline{std::thread::sleep(Duration::from_millis(10));}
        assert!(milvago_browser_agent::Timestamp::now()>expires);expired_after_rename=true;
    }Ok((ACCOUNT,MACHINE.into()))});
    assert!(expired_after_rename);assert!(result.is_err());assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());assert!(!f.pending().exists());f.run().unwrap();assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());f.no_enrollment();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_recovers_only_identical_complete_pending_bytes(){let f=Fixture::new();files::inject(Fault::RuntimeStaged);assert!(f.run().is_err()&&files::fault_consumed());assert!(!f.runtime().exists()&&f.intent().exists()&&f.pending().exists());f.run().unwrap();assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());assert!(!f.pending().exists());let g=Fixture::new();g.write_intent();g.write(&g.pending(),b"foreign",0o644);assert!(g.run().is_err());assert_eq!(fs::read(g.pending()).unwrap(),b"foreign");assert!(!g.runtime().exists());}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_monotone_admission_expiry_cannot_be_reopened_by_fresh_wall_time(){
    let mut f=Fixture::new();let expires=(milvago_browser_agent::Timestamp::now()+time::Duration::minutes(5)).rfc3339_seconds();f.change_manifest(|v|v["expires_at"]=json!(expires));let expires=milvago_browser_agent::Timestamp::parse_rfc3339(&expires).unwrap();
    let mut context=f.context().unwrap();context.release.fresh().unwrap();context.publication=Some(context.release.publication_budget(expires-time::Duration::milliseconds(1),Instant::now()-Duration::from_millis(2)).unwrap());let mut observed=false;
    assert!(perform(context,||{observed=true;Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(!observed&&!f.intent().exists()&&!f.runtime().exists()&&!f.pending().exists());f.no_enrollment();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_rechecks_expiry_and_duration_after_all_context_closes(){
    let mut f=Fixture::new();let expires=(milvago_browser_agent::Timestamp::now()+time::Duration::seconds(3)).rfc3339_seconds();f.change_manifest(|v|v["expires_at"]=json!(expires));AFTER_CLOSE.with(|delay|{assert!(delay.get().is_none());delay.set(Some(Duration::from_secs(4)));});let mut calls=0;
    assert!(f.run_with(||{calls+=1;Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(calls>=9);assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());f.run().unwrap();
    let g=Fixture::new();g.run().unwrap();let mut context=g.context().unwrap();assert!(context.reconcile_final);context.budget=(Instant::now()-Duration::from_secs(29)).into();AFTER_CLOSE.with(|delay|{assert!(delay.get().is_none());delay.set(Some(Duration::from_millis(1100)));});let mut calls=0;
    assert!(perform(context,||{calls+=1;Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(calls>=6);assert_eq!(fs::read(g.runtime()).unwrap(),g.expected());g.run().unwrap();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_io_failures_never_reset_private_intent_or_committed_publication(){for fault in [Fault::RuntimeIntentCreate,Fault::RuntimeIntentWrite,Fault::RuntimeStaged,Fault::RuntimeBeforeRename,Fault::RuntimeAfterRename,Fault::RuntimeSynced,Fault::RuntimeClose]{let f=Fixture::new();files::inject(fault);assert!(f.run().is_err()&&files::fault_consumed());assert!(f.intent().exists());let committed=matches!(fault,Fault::RuntimeAfterRename|Fault::RuntimeSynced|Fault::RuntimeClose);assert_eq!(f.runtime().exists(),committed);if committed{assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());}let old=fs::read(f.intent()).unwrap();if fault==Fault::RuntimeIntentCreate{assert!(f.run().is_err());}else{f.run().unwrap();}assert_eq!(fs::read(f.intent()).unwrap(),old);f.no_enrollment();}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_binds_both_record_guids_and_machine_across_invocations(){for which in 0..3{let mut f=Fixture::new();f.run().unwrap();let before=fs::read(f.runtime()).unwrap();match which{0=>f.account.user_record=uuid::Uuid::from_bytes([19;16]),1=>f.account.group_record=uuid::Uuid::from_bytes([19;16]),_=>f.machine="macos|bb123456-1234-4321-abcd-0123456789ab".into()};assert!(f.run().is_err());assert_eq!(fs::read(f.runtime()).unwrap(),before);}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_rechecks_native_identity_at_every_guard_phase(){for which in 0..3{for phase in 0..9{let f=Fixture::new();let mut calls=0;let mut changed=false;assert!(f.run_with(||{let current=calls;calls+=1;let(mut a,mut m)=(ACCOUNT,MACHINE.to_owned());if current==phase{changed=true;match which{0=>a.user_record=uuid::Uuid::from_bytes([19;16]),1=>a.group_record=uuid::Uuid::from_bytes([19;16]),_=>m="macos|bb123456-1234-4321-abcd-0123456789ab".into()}}Ok((a,m))}).is_err());assert!(changed,"{which}/{phase}");assert_eq!(f.intent().exists(),phase>=1);assert_eq!(f.runtime().exists(),phase>=5);if f.runtime().exists(){assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());}f.no_enrollment();}}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_lost_private_binding_refuses_reconstruction(){let f=Fixture::new();f.run().unwrap();fs::remove_file(f.intent()).unwrap();assert!(f.run().is_err());assert!(!f.intent().exists());assert_eq!(fs::read(f.runtime()).unwrap(),f.expected());}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_reconciliation_cannot_recreate_a_final_lost_after_admission(){let f=Fixture::new();f.run().unwrap();let mut removed=false;assert!(f.run_with(||{if !removed{removed=true;fs::remove_file(f.runtime()).unwrap();}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(removed&&f.intent().exists()&&!f.runtime().exists()&&!f.pending().exists());}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_refuses_different_authorized_requirements_without_overwrite(){let mut f=Fixture::new();f.run().unwrap();let old=fs::read(f.runtime()).unwrap();f.change_manifest(|v|v["helpers"]["review"]["cdhashes"]=json!(["11".repeat(20)]));assert!(f.run().is_err());assert_eq!(fs::read(f.runtime()).unwrap(),old);}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_refuses_redirected_and_linked_inputs(){for which in 0..3{let f=Fixture::new();f.write_intent();match which{0=>{let p=f.intent();fs::rename(&p,f.installation().join("old")).unwrap();symlink("old",p).unwrap();},1=>fs::hard_link(f.intent(),f.installation().join("alias")).unwrap(),_=>{f.write(&f.public().join("other"),&f.expected(),0o644);symlink("other",f.pending()).unwrap();}}assert!(f.run().is_err());assert!(!f.runtime().exists());}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_prepare_detects_parent_replacement_before_any_publication(){let f=Fixture::new();let mut changed=false;assert!(f.run_with(||{if !changed{changed=true;fs::rename(f.public(),f.root.path().join("old")).unwrap();fs::create_dir(f.public()).unwrap();fs::set_permissions(f.public(),fs::Permissions::from_mode(0o755)).unwrap();}Ok((ACCOUNT,MACHINE.into()))}).is_err());assert!(changed&&!f.runtime().exists());assert!(!f.root.path().join("old/installation/runtime-bootstrap.json").exists());}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_runtime_binding_checks_release_key_separation_and_original_runtime_bytes(){let f=Fixture::new();f.run().unwrap();let installation=RootDirectory::fixture(&f.installation(),true).unwrap();let binding=Binding::load(&installation,&f.expected(),ACCOUNT,MACHINE).unwrap();let release_key=STANDARD.encode(SigningKey::from_bytes(&[42;32]).verifying_key().to_bytes());let mut p=InstallerProvision{server_url:"https://control.invalid".into(),policy_public_key:STANDARD.encode(SigningKey::from_bytes(&[81;32]).verifying_key().to_bytes()),update_public_key:release_key.clone(),bootstrap_token:"synthetic-unused".into(),profile_id:uuid::Uuid::new_v4(),edition:crate::extension_update::EDITION.into(),platform:"macos".into(),version:env!("CARGO_PKG_VERSION").into(),expires_at:milvago_browser_agent::Timestamp::now()+time::Duration::hours(1)};binding.provision(&p).unwrap();p.policy_public_key=release_key;assert!(binding.provision(&p).is_err());p.policy_public_key="foreign".into();p.update_public_key=STANDARD.encode(SigningKey::from_bytes(&[43;32]).verifying_key().to_bytes());assert!(binding.provision(&p).is_err());let mut bytes=f.expected();bytes[0]^=1;assert!(Binding::load(&installation,&bytes,ACCOUNT,MACHINE).is_err());binding.close().unwrap();installation.close().unwrap();}
