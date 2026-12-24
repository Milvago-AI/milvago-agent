//! Recoverable explicit administrator transitions. The journal is a root-only
//! intent record, never a grant or a replacement for the current ledger.
use super::{Anchor,enrollment::Installation,files::{Directory,EnrollmentLock}};
use crate::{Result,linux_proxy_binding::{Binding,LIMIT,origin}};
use serde::{Deserialize,Serialize};
use std::path::Path;

const JOURNAL:&str="proxy-transition.json";
const JOURNAL_LIMIT:usize=16*1024;
#[derive(Clone,Copy,PartialEq,Eq)]
enum Stage{Journal,Configuration,Private,Public,Complete}
#[derive(Deserialize,Serialize)]
#[serde(deny_unknown_fields)]
struct Transition{
    version:u32,
    old_anchor:Anchor,
    new_anchor:Anchor,
    old_binding:Binding,
    new_binding:Binding,
    old_public_present:bool,
}
fn same_anchor(left:&Anchor,right:&Anchor)->bool{
    left.version==right.version&&left.agent_uid==right.agent_uid&&left.device_id==right.device_id
        &&left.server_url==right.server_url&&left.public_key==right.public_key
}
fn binds(binding:&Binding,anchor:&Anchor)->Result<bool>{
    Ok(anchor.version==1&&binding.agent_uid==anchor.agent_uid&&binding.device_id==anchor.device_id
        &&binding.origin==origin(&anchor.server_url)?&&binding.organization_anchor==anchor.public_key)
}
fn candidate(installation:&Installation,anchor:&Anchor,id:String)->Result<Binding>{
    let result=Binding{version:1,edition:installation.edition.clone(),installation_id:id,
        agent_uid:installation.agent_uid,agent_gid:installation.agent_gid,device_id:anchor.device_id.clone(),
        origin:origin(&anchor.server_url)?,organization_anchor:anchor.public_key.clone()};
    result.validate(&installation.edition)?;
    if !binds(&result,anchor)?{return Err("proxy transition anchor mismatch".into());}Ok(result)
}
impl Transition{
    fn validate(&self,installation:&Installation)->Result<()>{
        if self.version!=1||installation.enroll{return Err("invalid manual proxy transition".into());}
        self.old_binding.validate(&installation.edition)?;self.new_binding.validate(&installation.edition)?;
        if !binds(&self.old_binding,&self.old_anchor)?||!binds(&self.new_binding,&self.new_anchor)?
            ||self.new_binding.agent_uid!=installation.agent_uid||self.new_binding.agent_gid!=installation.agent_gid
            ||self.old_binding.installation_id==self.new_binding.installation_id||self.old_binding.same_enrollment(&self.new_binding){
            return Err("proxy transition binding mismatch".into());
        }
        Ok(())
    }
}

pub(super) struct Scope<'a>{
    config:&'a Directory,home:&'a Directory,export:Directory,installation:&'a Installation,_lock:&'a EnrollmentLock,
}
impl<'a> Scope<'a>{
    pub(super) fn new(config:&'a Directory,home:&'a Directory,export_root:&Path,installation:&'a Installation,lock:&'a EnrollmentLock)->Result<Self>{
        installation.validate()?;
        if installation.enroll{return Err("automatic enrollment cannot create a manual transition".into());}
        Directory::proxy_export(export_root)?;
        let export=Directory::proxy_export(&export_root.join(&installation.edition))?;
        Ok(Self{config,home,export,installation,_lock:lock})
    }
    pub(super) fn recover(&self,requested:Option<&Anchor>,validate:&impl Fn(&Anchor)->Result<()>)->Result<bool>{
        self.recover_with(requested,validate,&mut |_|Ok(()))
    }
    fn recover_with(&self,requested:Option<&Anchor>,validate:&impl Fn(&Anchor)->Result<()>,after:&mut impl FnMut(Stage)->Result<()>)->Result<bool>{
        let Some(bytes)=self.home.read_optional(JOURNAL,JOURNAL_LIMIT)? else{return Ok(false)};
        let transition:Transition=serde_json::from_slice(&bytes)?;transition.validate(self.installation)?;
        if requested.is_some_and(|anchor|!same_anchor(anchor,&transition.new_anchor)){return Err("another manual proxy transition is pending".into());}
        self.apply(&transition,&bytes,validate,after)?;Ok(true)
    }
    pub(super) fn manual(&self,anchor:&Anchor,validate:&impl Fn(&Anchor)->Result<()>)->Result<bool>{
        self.manual_with(anchor,validate,&mut |_|Ok(()))
    }
    fn manual_with(&self,anchor:&Anchor,validate:&impl Fn(&Anchor)->Result<()>,after:&mut impl FnMut(Stage)->Result<()>)->Result<bool>{
        if self.recover_with(Some(anchor),validate,after)?{return Ok(true);}
        validate(anchor)?;
        let Some(bytes)=self.home.read_optional("proxy-binding.json",LIMIT)? else{return Ok(false)};
        let previous:Binding=serde_json::from_slice(&bytes)?;previous.validate(&self.installation.edition)?;
        if previous.agent_gid==self.installation.agent_gid&&previous.agent_uid==self.installation.agent_uid&&binds(&previous,anchor)?{return Ok(false);}
        let old_anchor:Anchor=serde_json::from_slice(&self.config.read("anchor.json",JOURNAL_LIMIT)?)?;
        if !binds(&previous,&old_anchor)?{return Err("old proxy binding and anchor disagree".into());}
        let public=self.export.read_proxy_binding()?;
        if public.as_ref().is_some_and(|value|value!=&previous){return Err("old public proxy binding disagrees".into());}
        let transition=Transition{version:1,old_anchor,new_anchor:anchor.clone(),old_binding:previous,
            new_binding:candidate(self.installation,anchor,uuid::Uuid::new_v4().to_string())?,old_public_present:public.is_some()};
        transition.validate(self.installation)?;
        let bytes=serde_json::to_vec(&transition)?;
        if bytes.len()>JOURNAL_LIMIT{return Err("proxy transition journal exceeds limit".into());}
        self.home.write(JOURNAL,&bytes)?;after(Stage::Journal)?;
        self.apply(&transition,&bytes,validate,after)?;Ok(true)
    }
    fn phase(&self,transition:&Transition)->Result<u8>{
        let anchor:Anchor=serde_json::from_slice(&self.config.read("anchor.json",JOURNAL_LIMIT)?)?;
        let binding:Binding=serde_json::from_slice(&self.home.read("proxy-binding.json",LIMIT)?)?;
        let public=self.export.read_proxy_binding()?;
        // Only ordered prefixes of this exact recorded transition are recoverable.
        // Never infer intent from a convenient mixture of independently valid files.
        for phase in (0..=3).rev(){
            let expected_anchor=if phase==0{&transition.old_anchor}else{&transition.new_anchor};
            let expected_binding=if phase<2{&transition.old_binding}else{&transition.new_binding};
            let expected_public=if phase==3{Some(&transition.new_binding)}else if transition.old_public_present{Some(&transition.old_binding)}else{None};
            if same_anchor(&anchor,expected_anchor)&&&binding==expected_binding&&public.as_ref()==expected_public{return Ok(phase);}
        }
        Err("proxy transition files are not a recorded prefix".into())
    }
    fn apply(&self,transition:&Transition,bytes:&[u8],validate:&impl Fn(&Anchor)->Result<()>,after:&mut impl FnMut(Stage)->Result<()>)->Result<()>{
        validate(&transition.new_anchor)?;
        let phase=self.phase(transition)?;
        if phase<1{self.config.write("anchor.json",&serde_json::to_vec(&transition.new_anchor)?)?;after(Stage::Configuration)?;}
        if phase<2{self.home.write("proxy-binding.json",&serde_json::to_vec(&transition.new_binding)?)?;after(Stage::Private)?;}
        if phase<3{self.export.publish_proxy_binding(&transition.new_binding)?;after(Stage::Public)?;}
        if self.phase(transition)?!=3{return Err("proxy transition did not settle".into());}
        validate(&transition.new_anchor)?;
        self.home.complete_proxy_transition(bytes)?;after(Stage::Complete)?;Ok(())
    }
}

#[cfg(test)]mod tests{
    use super::*;
    use super::super::{Authority,Ledger};
    use std::{fs,os::unix::fs::PermissionsExt,path::PathBuf};
    struct Fixture{_root:tempfile::TempDir,config:Directory,home:Directory,public:PathBuf,installation:Installation,old:Anchor}
    impl Fixture{
        fn new()->Self{
            assert_eq!(unsafe{libc::geteuid()},0);
            let root=tempfile::tempdir_in(std::env::var_os("TMPDIR").expect("isolated scratch required")).unwrap();
            let config=Directory::create(&root.path().join("configuration"),0o700).unwrap();
            let home=Directory::create(&root.path().join("state"),0o700).unwrap();
            let public=root.path().join("public");fs::create_dir(&public).unwrap();fs::set_permissions(&public,fs::Permissions::from_mode(0o755)).unwrap();
            fs::create_dir(public.join("community")).unwrap();fs::set_permissions(public.join("community"),fs::Permissions::from_mode(0o755)).unwrap();
            use base64::Engine as _;
            let key=base64::engine::general_purpose::STANDARD.encode(ed25519_dalek::SigningKey::from_bytes(&[91;32]).verifying_key().as_bytes());
            let installation=Installation{version:1,edition:"community".into(),agent_uid:1000,agent_gid:1001,enroll:false,portable:false};
            let old=Anchor{version:1,agent_uid:1000,server_url:"https://server.example.test".into(),public_key:key.clone(),device_id:"11111111-1111-4111-8111-111111111111".into()};
            let provision=crate::bootstrap::InstallerProvision{server_url:old.server_url.clone(),policy_public_key:key.clone(),update_public_key:key,bootstrap_token:"fixture".into(),profile_id:uuid::Uuid::new_v4(),edition:"community".into(),platform:"linux".into(),version:env!("CARGO_PKG_VERSION").into(),expires_at:milvago_browser_agent::Timestamp::now()+time::Duration::hours(1)};
            config.write("installation.json",&serde_json::to_vec(&installation).unwrap()).unwrap();config.write("provision.json",&serde_json::to_vec(&provision).unwrap()).unwrap();
            config.write("anchor.json",&serde_json::to_vec(&old).unwrap()).unwrap();
            let lock=home.enrollment_lock().unwrap();super::super::proxy_binding::Prepared::new(&home,&public,&installation,&old,&lock).unwrap().publish().unwrap();drop(lock);
            Self{_root:root,config,home,public,installation,old}
        }
        fn scope<'a>(&'a self,lock:&'a EnrollmentLock)->Scope<'a>{Scope::new(&self.config,&self.home,&self.public,&self.installation,lock).unwrap()}
        fn next(&self)->Anchor{let mut next=self.old.clone();next.device_id="22222222-2222-4222-8222-222222222222".into();next}
        fn validate(&self,anchor:&Anchor)->Result<()>{
            let installation=serde_json::from_slice(&self.config.read("installation.json",4096)?)?;
            let provision=serde_json::from_slice(&self.config.read("provision.json",16384)?)?;
            super::super::enrollment::validate_root_anchor(&installation,&provision,&self.home,anchor)
        }
        fn snapshot(&self)->Vec<Option<Vec<u8>>>{vec![self.config.read_optional("anchor.json",16384).unwrap(),self.home.read_optional("proxy-binding.json",LIMIT).unwrap(),fs::read(self.public.join("community/anchor.json")).ok(),self.home.read_optional(JOURNAL,JOURNAL_LIMIT).unwrap()]}
        fn pending(&self,scope:&Scope<'_>){assert!(scope.manual_with(&self.next(),&|a|self.validate(a),&mut |stage|if stage==Stage::Journal{Err("simulated interruption".into())}else{Ok(())}).is_err());}
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_transition_retries_each_write_without_a_new_uuid(){
        for missing in [false,true]{for stage in [Stage::Journal,Stage::Configuration,Stage::Private,Stage::Public,Stage::Complete]{
            let f=Fixture::new();if missing{fs::remove_file(f.public.join("community/anchor.json")).unwrap();}
            let lock=f.home.enrollment_lock().unwrap();let scope=f.scope(&lock);let next=f.next();
            assert!(scope.manual_with(&next,&|a|f.validate(a),&mut |at|if at==stage{Err("simulated interruption".into())}else{Ok(())}).is_err());
            let expected=match f.home.read_optional(JOURNAL,JOURNAL_LIMIT).unwrap(){Some(bytes)=>serde_json::from_slice::<Transition>(&bytes).unwrap().new_binding.installation_id,None=>serde_json::from_slice::<Binding>(&f.home.read("proxy-binding.json",LIMIT).unwrap()).unwrap().installation_id};
            scope.recover(None,&|a|f.validate(a)).unwrap();assert!(!scope.manual(&next,&|a|f.validate(a)).unwrap());
            let bound:Binding=serde_json::from_slice(&f.home.read("proxy-binding.json",LIMIT).unwrap()).unwrap();assert_eq!(bound.installation_id,expected);assert_eq!(bound.device_id,next.device_id);
            let anchor:Anchor=serde_json::from_slice(&f.config.read("anchor.json",16384).unwrap()).unwrap();assert!(same_anchor(&anchor,&next));
            assert!(f.home.read_optional(JOURNAL,JOURNAL_LIMIT).unwrap().is_none());assert_eq!(fs::read(f.public.join("community/anchor.json")).unwrap(),f.home.read("proxy-binding.json",LIMIT).unwrap());
        }}
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_transition_refuses_nonprefix_file_combinations(){
        for mask in [1,2,3,5]{
            let f=Fixture::new();let lock=f.home.enrollment_lock().unwrap();let scope=f.scope(&lock);f.pending(&scope);
            let transition:Transition=serde_json::from_slice(&f.home.read(JOURNAL,JOURNAL_LIMIT).unwrap()).unwrap();
            f.config.write("anchor.json",&serde_json::to_vec(if mask&4!=0{&transition.new_anchor}else{&transition.old_anchor}).unwrap()).unwrap();
            f.home.write("proxy-binding.json",&serde_json::to_vec(if mask&2!=0{&transition.new_binding}else{&transition.old_binding}).unwrap()).unwrap();
            scope.export.publish_proxy_binding(if mask&1!=0{&transition.new_binding}else{&transition.old_binding}).unwrap();
            let before=f.snapshot();assert!(scope.recover(None,&|a|f.validate(a)).is_err());assert_eq!(f.snapshot(),before);
        }
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_transition_rejects_corrupt_or_unrelated_journals(){
        for kind in 0..5{
            let f=Fixture::new();let lock=f.home.enrollment_lock().unwrap();let scope=f.scope(&lock);f.pending(&scope);
            let mut value:serde_json::Value=serde_json::from_slice(&f.home.read(JOURNAL,JOURNAL_LIMIT).unwrap()).unwrap();
            match kind{0=>value["version"]=2.into(),1=>value["extra"]="unknown".into(),2=>value["new_binding"]["installation_id"]=value["old_binding"]["installation_id"].clone(),3=>value["new_anchor"]["device_id"]="33333333-3333-4333-8333-333333333333".into(),_=>value["old_anchor"]["server_url"]="https://other.example.test".into()}
            f.home.write(JOURNAL,&serde_json::to_vec(&value).unwrap()).unwrap();let before=f.snapshot();
            assert!(scope.recover(None,&|a|f.validate(a)).is_err());assert_eq!(f.snapshot(),before);
        }
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_transition_never_resets_an_incompatible_durable_ledger(){
        let f=Fixture::new();let lock=f.home.enrollment_lock().unwrap();let scope=f.scope(&lock);f.pending(&scope);
        let mut ledger=Authority::new(f.old.clone(),Ledger::default()).unwrap().ledger;ledger.settings_revision=17;ledger.catalog_revision=19;
        ledger.used_runs.insert("33333333-3333-4333-8333-333333333333".into(),milvago_browser_agent::Timestamp::now()+time::Duration::hours(1));
        let bytes=serde_json::to_vec(&ledger).unwrap();f.home.write("authority.json",&bytes).unwrap();let before=f.snapshot();
        assert!(scope.recover(None,&|a|f.validate(a)).is_err());assert_eq!(f.snapshot(),before);assert_eq!(f.home.read("authority.json",128*1024).unwrap(),bytes);
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_transition_requires_current_root_profile_and_account(){
        for account in [false,true]{
            let f=Fixture::new();let lock=f.home.enrollment_lock().unwrap();let scope=f.scope(&lock);f.pending(&scope);
            let name=if account{"installation.json"}else{"provision.json"};let mut value:serde_json::Value=serde_json::from_slice(&f.config.read(name,16384).unwrap()).unwrap();
            if account{value["agent_uid"]=2000.into();}else{value["server_url"]="https://other.example.test".into();}
            f.config.write(name,&serde_json::to_vec(&value).unwrap()).unwrap();let before=f.snapshot();
            assert!(scope.recover(None,&|a|f.validate(a)).is_err());assert_eq!(f.snapshot(),before);
        }
    }
    #[test]#[ignore="Requires isolated root filesystem"]
    fn linux_proxy_root_transition_cannot_be_replaced_by_a_different_manual_request(){
        let f=Fixture::new();let lock=f.home.enrollment_lock().unwrap();let scope=f.scope(&lock);f.pending(&scope);let before=f.snapshot();
        let mut other=f.next();other.device_id="33333333-3333-4333-8333-333333333333".into();
        assert!(scope.recover(Some(&other),&|a|f.validate(a)).is_err());assert_eq!(f.snapshot(),before);
        assert!(scope.recover(None,&|a|f.validate(a)).unwrap());
    }
}
