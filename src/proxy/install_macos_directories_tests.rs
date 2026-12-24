use super::*;
use std::{fs,os::unix::fs::{PermissionsExt,symlink},path::PathBuf};
use serde_json::{Value,json};
const MACHINE:&str="macos|ab123456-1234-4321-abcd-0123456789ab";
struct Fixture{scratch:tempfile::TempDir,parent:PathBuf}
impl Fixture{
    fn new()->Self{
        assert_eq!(unsafe{libc::getuid()},0);assert_eq!(unsafe{libc::geteuid()},0);
        let scratch=tempfile::tempdir_in(std::env::var_os("TMPDIR").expect("isolated TMPDIR")).unwrap();let parent=scratch.path().join("support");
        fs::create_dir(&parent).unwrap();fs::set_permissions(&parent,fs::Permissions::from_mode(0o755)).unwrap();Self{scratch,parent}
    }
    fn root(&self)->PathBuf{self.parent.join(FINAL)}
    fn stage(&self)->PathBuf{self.parent.join(STAGE)}
    fn edition(&self)->PathBuf{self.root().join(crate::extension_update::EDITION)}
    fn context(&self)->Result<Context>{Context::load(open(&self.parent,false)?,MACHINE.into())}
    fn run(&self)->Result<()>{self.run_with(||Ok(MACHINE.into()))}
    fn run_with(&self,observe:impl FnMut()->Result<String>)->Result<()>{perform(self.context()?,observe)}
    fn write(&self,name:&str,bytes:&[u8],mode:u32){let path=self.parent.join(name);fs::write(&path,bytes).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();}
    fn stopped(&self,point:Fault){inject(point);assert!(self.run().is_err());assert!(fault_consumed());}
    fn no_extra_state(&self){for name in ["state","bin","flow-service","run","runtime.json","anchor.json"]{assert!(!self.edition().join(name).exists());}}
    fn snapshot(&self,name:&str)->(u64,u64,i64,i64,Vec<u8>){let path=self.parent.join(name);let m=fs::metadata(&path).unwrap();(m.dev(),m.ino(),m.mtime(),m.ctime(),fs::read(path).unwrap())}
    fn paths(&self,staged:bool)->[PathBuf;4]{let base=if staged{self.stage()}else{self.root()};let edition=base.join(crate::extension_update::EDITION);let installation=edition.join("installation");let registration=installation.join("registration");[base,edition,installation,registration]}
    fn rebuild(&self,staged:bool,from:usize){for(path,mode)in self.paths(staged).into_iter().zip([0o755,0o755,0o700,0o700]).skip(from){fs::create_dir(&path).unwrap();fs::set_permissions(path,fs::Permissions::from_mode(mode)).unwrap();}}
    fn valid_layout(&self,staged:bool){let parent=open(&self.parent,false).unwrap();let layout=Layout::load(&parent,staged).unwrap();layout.check(true).unwrap();layout.finish().unwrap();parent.close().unwrap();}
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_fixed_mixed_case_presence_never_widens_variable_paths(){
    let f=Fixture::new();let parent=open(&f.parent,false).unwrap();
    for name in ["Milvago","MILVAGO","../Milvago","a/Milvago","milvago/.."]{assert!(parent.has_entry(name).is_err());}
    assert!(!parent.milvago_root_present().unwrap());f.run().unwrap();assert!(parent.milvago_root_present().unwrap());
    assert!(parent.has_entry("Milvago").is_err());let private=open(&f.edition().join("installation"),true).unwrap();assert!(private.milvago_root_present().is_err());private.close().unwrap();parent.close().unwrap();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_creates_only_four_fixed_directories_and_private_journals(){
    let f=Fixture::new();f.run().unwrap();assert!(!f.stage().exists());
    for(path,mode)in[(f.root(),0o755),(f.edition(),0o755),(f.edition().join("installation"),0o700),(f.edition().join("installation/registration"),0o700)]{
        let m=fs::symlink_metadata(path).unwrap();assert!(m.is_dir());assert_eq!((m.uid(),m.gid(),m.mode()&0o7777),(0,0,mode));
    }
    for name in [INTENT,PREPARED,COMPLETE,LOCK]{let m=fs::metadata(f.parent.join(name)).unwrap();assert!(m.is_file());assert_eq!((m.uid(),m.gid(),m.mode()&0o7777,m.nlink()),(0,0,0o600,1));}
    let prepared:serde_json::Value=serde_json::from_slice(&fs::read(f.parent.join(PREPARED)).unwrap()).unwrap();
    assert_eq!(prepared["schema"],json!(2));
    for node in prepared["directories"].as_array().unwrap(){
        assert_eq!(node["volume"].as_array().unwrap().len(),16);
        assert!(node.get("device").is_none());
        assert!(node["inode"].as_u64().unwrap()>0);
    }
    let parent=open(&f.parent,false).unwrap();let layout=Layout::load(&parent,false).unwrap();layout.check(true).unwrap();layout.finish().unwrap();parent.close().unwrap();f.no_extra_state();
}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_exact_retry_preserves_objects_and_all_journal_bytes(){let f=Fixture::new();f.run().unwrap();let before=[f.snapshot(INTENT),f.snapshot(PREPARED),f.snapshot(COMPLETE)];let ids=fs::metadata(f.root()).unwrap();f.run().unwrap();assert_eq!(before,[f.snapshot(INTENT),f.snapshot(PREPARED),f.snapshot(COMPLETE)]);let after=fs::metadata(f.root()).unwrap();assert_eq!((ids.dev(),ids.ino(),ids.ctime()),(after.dev(),after.ino(),after.ctime()));f.no_extra_state();}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_existing_empty_or_populated_prefix_is_never_adopted(){for populated in [false,true]{let f=Fixture::new();fs::create_dir(f.root()).unwrap();fs::set_permissions(f.root(),fs::Permissions::from_mode(0o755)).unwrap();if populated{fs::write(f.root().join("foreign"),b"foreign").unwrap();}let before=fs::metadata(f.root()).unwrap();assert!(f.run().is_err());assert!(!f.parent.join(INTENT).exists()&&!f.stage().exists());assert_eq!(fs::metadata(f.root()).unwrap().ino(),before.ino());if populated{assert_eq!(fs::read(f.root().join("foreign")).unwrap(),b"foreign");}}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_existing_stage_is_not_adopted_without_prepared_identities(){for journaled in [false,true]{let f=Fixture::new();if journaled{f.stopped(Fault::DirectoryIntent);}fs::create_dir(f.stage()).unwrap();fs::set_permissions(f.stage(),fs::Permissions::from_mode(0o755)).unwrap();let inode=fs::metadata(f.stage()).unwrap().ino();assert!(f.run().is_err());assert_eq!(fs::metadata(f.stage()).unwrap().ino(),inode);assert!(!f.root().exists()&&!f.parent.join(PREPARED).exists());assert_eq!(f.parent.join(INTENT).exists(),journaled);}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_failure_phases_have_explicit_checked_recovery(){for point in [Fault::DirectoryIntentCreate,Fault::DirectoryIntentWrite,Fault::DirectoryIntent,Fault::DirectoryStage,Fault::DirectoryPrepared,Fault::DirectoryBeforeRename,Fault::DirectoryAfterRename,Fault::DirectoryComplete,Fault::DirectoryClose]{
    let f=Fixture::new();f.stopped(point);assert!(f.parent.join(INTENT).exists());let intent=fs::read(f.parent.join(INTENT)).unwrap();
    if matches!(point,Fault::DirectoryIntentCreate|Fault::DirectoryStage){assert!(f.run().is_err());assert!(!f.root().exists());}
    else{f.run().unwrap();assert!(f.root().is_dir()&&!f.stage().exists());f.no_extra_state();}
    assert_eq!(fs::read(f.parent.join(INTENT)).unwrap(),intent);
}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_lost_prepared_stage_is_not_recreated(){let f=Fixture::new();f.stopped(Fault::DirectoryPrepared);let before=f.snapshot(PREPARED);fs::remove_dir_all(f.stage()).unwrap();assert!(f.run().is_err());assert!(!f.root().exists()&&!f.stage().exists());assert_eq!(before,f.snapshot(PREPARED));}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_lost_complete_final_is_not_recreated(){let f=Fixture::new();f.run().unwrap();let before=f.snapshot(COMPLETE);fs::remove_dir_all(f.root()).unwrap();assert!(f.run().is_err());assert!(!f.root().exists()&&!f.stage().exists());assert_eq!(before,f.snapshot(COMPLETE));}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_missing_private_intent_never_reconstructs_from_final(){let f=Fixture::new();f.run().unwrap();let inode=fs::metadata(f.root()).unwrap().ino();fs::remove_file(f.parent.join(INTENT)).unwrap();assert!(f.run().is_err());assert!(!f.parent.join(INTENT).exists());assert_eq!(fs::metadata(f.root()).unwrap().ino(),inode);}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_intent_is_canonical_closed_and_bound_to_machine_and_edition(){for which in 0..8{
    let f=Fixture::new();f.stopped(Fault::DirectoryIntent);let raw=fs::read(f.parent.join(INTENT)).unwrap();let mut value:Value=serde_json::from_slice(&raw).unwrap();
    match which{0=>value["machine"]=json!("macos|bb123456-1234-4321-abcd-0123456789ab"),1=>value["edition"]=json!("foreign"),2=>value["schema"]=json!(true),3=>value["kind"]=json!("other"),4=>value["transaction"]=json!("00000000-0000-0000-0000-000000000000"),5=>value["extra"]=json!([]),_=>{}}
    let mut bad=if which==6{[b" ".as_slice(),raw.as_slice()].concat()}else if which==7{let t=String::from_utf8(raw.clone()).unwrap();t.replacen("{","{\"schema\":1,",1).into_bytes()}else{serde_json::to_vec(&value).unwrap()};
    f.write(INTENT,&bad,0o600);assert!(f.run().is_err());assert!(!f.root().exists()&&!f.stage().exists());assert_eq!(fs::read(f.parent.join(INTENT)).unwrap(),bad);bad.clear();
}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_partial_or_changed_prepared_record_never_authorizes_publication(){for which in 0..6{
    let f=Fixture::new();f.stopped(Fault::DirectoryPrepared);let raw=fs::read(f.parent.join(PREPARED)).unwrap();let mut value:Value=serde_json::from_slice(&raw).unwrap();
    match which{0=>value["directories"][0]["inode"]=json!(0),1=>value["directories"][1]=value["directories"][0].clone(),2=>value["intent_sha256"]=json!("00".repeat(32)),3=>value["directories"][0]["extra"]=json!(1),_=>{}}
    let bad=if which==4{b"{".to_vec()}else if which==5{[raw.as_slice(),b"\n"].concat()}else{serde_json::to_vec(&value).unwrap()};f.write(PREPARED,&bad,0o600);assert!(f.run().is_err());assert!(!f.root().exists()&&f.stage().exists());assert_eq!(fs::read(f.parent.join(PREPARED)).unwrap(),bad);
}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_partial_or_foreign_complete_record_is_never_repaired(){for bad in [b"{".to_vec(),b"{}".to_vec(),b"{\"schema\":1,\"kind\":\"macos-directories-complete\",\"prepared_sha256\":\"foreign\"}".to_vec()]{let f=Fixture::new();f.run().unwrap();let inode=fs::metadata(f.root()).unwrap().ino();f.write(COMPLETE,&bad,0o600);assert!(f.run().is_err());assert_eq!(fs::read(f.parent.join(COMPLETE)).unwrap(),bad);assert_eq!(fs::metadata(f.root()).unwrap().ino(),inode);}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_unexpected_stage_entries_refuse_with_positive_control(){for path in ["foreign","community-placeholder","installation/foreign","installation/registration/foreign"]{
    let f=Fixture::new();f.stopped(Fault::DirectoryPrepared);let p=if path=="foreign"{f.stage().join(path)}else if path=="community-placeholder"{f.stage().join(crate::extension_update::EDITION).join("foreign")}else{f.stage().join(crate::extension_update::EDITION).join(path)};
    fs::write(&p,b"foreign").unwrap();assert!(f.run().is_err());assert!(!f.root().exists());assert_eq!(fs::read(&p).unwrap(),b"foreign");fs::remove_file(&p).unwrap();f.run().unwrap();assert!(f.root().is_dir());
}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_replaced_stage_child_cannot_reuse_prepared_inode_proof(){for index in 0..4{
    let f=Fixture::new();f.stopped(Fault::DirectoryPrepared);let path=f.paths(true)[index].clone();let old=f.parent.join("saved-old");
    fs::rename(&path,&old).unwrap();f.rebuild(true,index);f.valid_layout(true);
    assert!(f.run().is_err());assert!(!f.root().exists());assert!(old.is_dir());
    fs::remove_dir_all(&path).unwrap();fs::rename(&old,&path).unwrap();f.valid_layout(true);f.run().unwrap();assert!(f.root().is_dir()&&!f.stage().exists());
}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_replaced_final_never_changes_foreign_tree(){let f=Fixture::new();f.run().unwrap();let saved=f.parent.join("saved-old");fs::rename(f.root(),&saved).unwrap();f.rebuild(false,0);f.valid_layout(false);fs::write(f.root().join("foreign"),b"sentinel").unwrap();let before=f.snapshot(COMPLETE);let foreign_inode=fs::metadata(f.root()).unwrap().ino();assert!(f.run().is_err());assert_eq!(fs::metadata(f.root()).unwrap().ino(),foreign_inode);assert_eq!(fs::read(f.root().join("foreign")).unwrap(),b"sentinel");assert_eq!(before,f.snapshot(COMPLETE));assert!(saved.is_dir());fs::remove_dir_all(f.root()).unwrap();fs::rename(saved,f.root()).unwrap();f.run().unwrap();}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_links_public_journals_and_special_leaves_are_refused(){for which in 0..6{
    let f=Fixture::new();f.stopped(Fault::DirectoryIntent);let original=fs::read(f.parent.join(INTENT)).unwrap();
    match which{0=>{let old=f.parent.join("saved");fs::rename(f.parent.join(INTENT),&old).unwrap();symlink("saved",f.parent.join(INTENT)).unwrap();},1=>fs::hard_link(f.parent.join(INTENT),f.parent.join("alias")).unwrap(),2=>fs::set_permissions(f.parent.join(INTENT),fs::Permissions::from_mode(0o644)).unwrap(),3=>{fs::remove_file(f.parent.join(INTENT)).unwrap();fs::create_dir(f.parent.join(INTENT)).unwrap();},4=>{fs::remove_file(f.parent.join(INTENT)).unwrap();let path=std::ffi::CString::new(f.parent.join(INTENT).as_os_str().as_encoded_bytes()).unwrap();assert_eq!(unsafe{libc::mkfifo(path.as_ptr(),0o600)},0);},_=>{fs::create_dir(f.scratch.path().join("outside")).unwrap();symlink(f.scratch.path().join("outside"),f.root()).unwrap();}}
    assert!(f.run().is_err());assert!(!f.stage().exists());if which<3{let path=if which==0{f.parent.join("saved")}else{f.parent.join(INTENT)};assert_eq!(fs::read(path).unwrap(),original);}
}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_insecure_directory_modes_are_not_repaired(){for which in 0..5{let f=Fixture::new();if which==0{fs::set_permissions(&f.parent,fs::Permissions::from_mode(0o777)).unwrap();assert!(f.run().is_err());assert!(!f.root().exists());}else{f.run().unwrap();let path=match which{1=>f.root(),2=>f.edition(),3=>f.edition().join("installation"),_=>f.edition().join("installation/registration")};fs::set_permissions(&path,fs::Permissions::from_mode(0o777)).unwrap();assert!(f.run().is_err());assert_eq!(fs::metadata(path).unwrap().mode()&0o7777,0o777);}}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_existing_lock_is_validated_and_contention_has_no_tree_effect(){let f=Fixture::new();let parent=open(&f.parent,false).unwrap();let held=lock(&parent).unwrap();assert!(f.run().is_err());assert!(!f.parent.join(INTENT).exists()&&!f.stage().exists()&&!f.root().exists());close(held).unwrap();parent.close().unwrap();f.run().unwrap();let g=Fixture::new();g.write(LOCK,b"foreign",0o600);assert!(g.run().is_err());assert!(!g.root().exists()&&!g.parent.join(INTENT).exists());assert_eq!(fs::read(g.parent.join(LOCK)).unwrap(),b"foreign");}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_parent_replacement_is_detected_before_intent(){let f=Fixture::new();let mut changed=false;assert!(f.run_with(||{if !changed{changed=true;fs::rename(&f.parent,f.scratch.path().join("old-support")).unwrap();fs::create_dir(&f.parent).unwrap();fs::set_permissions(&f.parent,fs::Permissions::from_mode(0o755)).unwrap();}Ok(MACHINE.into())}).is_err());assert!(changed&&!f.root().exists()&&!f.stage().exists()&&!f.parent.join(INTENT).exists());assert!(!f.scratch.path().join("old-support").join(INTENT).exists());}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_machine_change_is_checked_at_each_publication_phase(){let baseline=Fixture::new();let mut phases=0;baseline.run_with(||{phases+=1;Ok(MACHINE.into())}).unwrap();assert!(phases>=9);for phase in 0..phases{let f=Fixture::new();let mut calls=0;let mut changed=false;assert!(f.run_with(||{let current=calls;calls+=1;if current==phase{changed=true;Ok("macos|bb123456-1234-4321-abcd-0123456789ab".into())}else{Ok(MACHINE.into())}}).is_err());assert!(changed,"{phase}");if f.root().exists(){assert!(!f.stage().exists());}else{assert!(!f.parent.join(COMPLETE).exists());}}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_racing_final_is_preserved_by_exclusive_rename(){for populated in [false,true]{let f=Fixture::new();let mut calls=0;let mut held=None;assert!(f.run_with(||{let phase=calls;calls+=1;if phase==5{assert!(f.stage().is_dir()&&f.parent.join(PREPARED).is_file()&&!f.root().exists());fs::create_dir(f.root()).unwrap();fs::set_permissions(f.root(),fs::Permissions::from_mode(0o755)).unwrap();if populated{fs::write(f.root().join("foreign"),b"sentinel").unwrap();}held=Some(File::open(f.root()).unwrap());}Ok(MACHINE.into())}).is_err());let held=held.expect("racing target was created before the rename syscall");assert_eq!((held.metadata().unwrap().dev(),held.metadata().unwrap().ino()),(fs::metadata(f.root()).unwrap().dev(),fs::metadata(f.root()).unwrap().ino()));assert!(f.stage().is_dir()&&!f.parent.join(COMPLETE).exists());if populated{assert_eq!(fs::read(f.root().join("foreign")).unwrap(),b"sentinel");}else{assert!(fs::read_dir(f.root()).unwrap().next().is_none());}assert!(f.run().is_err());}}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_budget_is_fixed_before_io_and_checked_after_closes(){let f=Fixture::new();let mut context=f.context().unwrap();context.budget=(Instant::now()-BUDGET).into();assert!(perform(context,||Ok(MACHINE.into())).is_err());assert!(!f.root().exists()&&!f.parent.join(INTENT).exists());let g=Fixture::new();let mut context=g.context().unwrap();context.budget=(Instant::now()-Duration::from_secs(28)).into();AFTER_CLOSE.with(|delay|delay.set(Some(Duration::from_millis(2100))));assert!(perform(context,||Ok(MACHINE.into())).is_err());assert!(g.parent.join(COMPLETE).exists());let before=g.snapshot(COMPLETE);g.run().unwrap();assert_eq!(before,g.snapshot(COMPLETE));}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_later_runtime_data_is_preserved_by_complete_retry(){let f=Fixture::new();f.run().unwrap();let data=f.edition().join("installation/registration/later");fs::write(&data,b"sentinel").unwrap();let before=f.snapshot(COMPLETE);f.run().unwrap();assert_eq!(fs::read(data).unwrap(),b"sentinel");assert_eq!(before,f.snapshot(COMPLETE));}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_uncompleted_final_with_new_data_requires_reconciliation(){let f=Fixture::new();f.stopped(Fault::DirectoryAfterRename);let data=f.edition().join("installation/registration/later");fs::write(&data,b"sentinel").unwrap();assert!(f.run().is_err());assert!(!f.parent.join(COMPLETE).exists());assert_eq!(fs::read(&data).unwrap(),b"sentinel");fs::remove_file(data).unwrap();f.run().unwrap();}
#[test]#[ignore="isolated root cap0 filesystem fixture"]
fn macos_directory_root_invalid_machine_never_creates_a_transaction(){for value in ["",MACHINE.trim_start_matches("macos|"),"macos|00000000-0000-0000-0000-000000000000","macos|AB123456-1234-4321-abcd-0123456789ab","image"]{let f=Fixture::new();assert!(Context::load(open(&f.parent,false).unwrap(),value.into()).is_err());assert!(!f.parent.join(INTENT).exists()&&!f.root().exists()&&!f.stage().exists());}}
#[test]#[ignore="isolated UID0 GID80 with CAP_CHOWN only filesystem fixture"]
fn macos_directory_group_fresh_objects_normalize_inherited_group_without_touching_parent_or_existing_lock(){
    assert_eq!(unsafe{libc::getgid()},80);assert_eq!(unsafe{libc::getegid()},80);
    let f=Fixture::new();let before=fs::metadata(&f.parent).unwrap();assert_eq!((before.uid(),before.gid(),before.mode()&0o7777),(0,80,0o755));
    let probe=f.parent.join("inheritance-probe");File::create(&probe).unwrap();assert_eq!(fs::metadata(&probe).unwrap().gid(),80);
    f.run().unwrap();let after=fs::metadata(&f.parent).unwrap();assert_eq!((before.dev(),before.ino(),before.uid(),before.gid(),before.mode()),(after.dev(),after.ino(),after.uid(),after.gid(),after.mode()));
    for path in f.paths(false).into_iter().chain([INTENT,PREPARED,COMPLETE,LOCK].map(|name|f.parent.join(name))){let m=fs::metadata(path).unwrap();assert_eq!((m.uid(),m.gid()),(0,0));}
    assert_eq!(fs::metadata(probe).unwrap().gid(),80);f.run().unwrap();f.no_extra_state();
    let g=Fixture::new();g.write(LOCK,b"",0o600);let before=fs::metadata(g.parent.join(LOCK)).unwrap();assert_eq!(before.gid(),80);assert!(g.run().is_err());let after=fs::metadata(g.parent.join(LOCK)).unwrap();assert_eq!((before.dev(),before.ino(),before.uid(),before.gid(),before.mode()),(after.dev(),after.ino(),after.uid(),after.gid(),after.mode()));assert!(!g.root().exists()&&!g.parent.join(INTENT).exists());
}
