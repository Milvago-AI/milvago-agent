//! Qualification tool only. No account, password or installation mutation.
// The creation half of the shared account file is deliberately unused here.
#![allow(dead_code)]
use std::io::Read;
use serde::Deserialize;
use serde_json::{Value,json};
mod extension_update{
    #[cfg(feature="commercial")]pub const EDITION:&str="commercial";
    #[cfg(not(feature="commercial"))]pub const EDITION:&str="community";
}
type Result<T,E=Box<dyn std::error::Error+Send+Sync>>=std::result::Result<T,E>;
// The shared file also holds the installer's account creation. These stand-ins
// let it compile here; nothing in this tool calls the creation path.
#[derive(Clone,Copy,PartialEq,Eq)]
struct Account{uid:u32,gid:u32,user_record:uuid::Uuid,group_record:uuid::Uuid}
impl Account{
    fn installed(_uid:u32)->Result<Self>{Err("observation only".into())}
    fn validate(self)->Result<()>{
        if self.uid==0||self.gid==0||self.uid>i32::MAX as u32||self.gid>i32::MAX as u32
            ||self.user_record.is_nil()||self.user_record==uuid::Uuid::max()||self.group_record.is_nil()||self.group_record==uuid::Uuid::max()
            ||self.user_record==self.group_record{return Err("invalid account".into());}Ok(())
    }
}
mod account_create{
    use super::{Account,Result};
    #[derive(Clone,Copy,Debug,PartialEq,Eq)]
    pub(super) enum Presence{Empty,Group,Complete}
    pub(super) trait Backend{
        fn inspect(&mut self,account:Account)->Result<Presence>;
        fn create_group(&mut self,account:Account)->Result<()>;
        fn create_user(&mut self,account:Account)->Result<()>;
    }
}
#[path="../../src/proxy/install_macos_account.rs"]
mod account;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{schema:u32,service_uid:u32,service_gid:u32}
fn execute(bytes:&[u8])->Result<Value,()>{
    if bytes.is_empty()||bytes.len()>512{return Err(());}
    let request:Request=serde_json::from_slice(bytes).map_err(|_|())?;
    if request.schema!=1||request.service_uid==0||request.service_gid==0||request.service_uid>i32::MAX as u32||request.service_gid>i32::MAX as u32{return Err(());}
    let observation=account::observe(request.service_uid,request.service_gid).map_err(|_|())?;
    let(user,group)=observation.record_ids();
    Ok(json!({"status":"observed_local_disabled_account_profile","edition":extension_update::EDITION,"node":"/Local/Default",
        "service_uid":observation.uid(),"service_gid":observation.gid(),"user_record_guid":user.to_string(),"group_record_guid":group.to_string(),
        "read_only_native_observation":true,"creation_operation_observed":false,"creation_ownership_verified":false,
        "credential_absence_verified":false,"all_authentication_paths_verified":false,"durable_incarnation_verified":false,"nss_consistency_verified":false,
        "native_runtime_qualified":false,"installable":false}))
}
fn main(){
    let mut bytes=Vec::new();
    let result=if std::env::args_os().len()!=1{Err(())}else{
        std::io::stdin().lock().take(513).read_to_end(&mut bytes).map_err(|_|()).and_then(|_|execute(&bytes))
    };
    match result{Ok(value)=>println!("{value}"),Err(())=>{println!("{}",json!({"status":"needs_validation","reason":"local disabled account profile not observed"}));std::process::exit(2);}}
}
#[cfg(test)]
mod tests{
    use super::*;
    fn request()->Value{json!({"schema":1,"service_uid":1000,"service_gid":1001})}
    #[test]fn account_cli_refuses_images_types_unknown_fields_and_duplicates(){
        for(key,bad)in[("schema",json!(true)),("service_uid",json!({"image":"synthetic"})),("service_gid",json!("1001")),("password",json!("synthetic-secret-marker")),("node",json!("/Search")),("record_guid",json!("claimed"))]{let mut v=request();v[key]=bad;assert!(execute(&serde_json::to_vec(&v).unwrap()).is_err());}
        let raw=serde_json::to_string(&request()).unwrap().replace("\"schema\":1","\"schema\":1,\"schema\":1");assert!(execute(raw.as_bytes()).is_err());
        for raw in [vec![],b"null".to_vec(),vec![b' ';513]]{assert!(execute(&raw).is_err());}
    }
    #[test]fn account_cli_cannot_select_another_profile_or_invalid_account(){
        for(key,bad)in[("service_uid",json!(0)),("service_gid",json!(0)),("service_uid",json!(2147483648u64)),("service_gid",json!(-1)),("schema",json!(2)),("edition",json!("foreign")),("home",json!("/Users/foreign"))]{let mut v=request();v[key]=bad;assert!(execute(&serde_json::to_vec(&v).unwrap()).is_err());}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn account_cli_never_mints_a_portable_native_observation(){assert!(execute(&serde_json::to_vec(&request()).unwrap()).is_err());}
}
