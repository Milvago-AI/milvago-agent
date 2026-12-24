//! Read-only account identity for a per-user Review resource namespace. A UID
//! selection is installer data, never permission to impersonate that account.
use serde::{Deserialize,Serialize};
use std::collections::BTreeMap;
pub(super) const REQUEST_LIMIT:usize=128;
const MAX_TEXT:usize=1024;
const MAX_ALIASES:usize=8;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Error{Identity,Record,Unavailable}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"macOS Review account identity unavailable")}}
impl std::error::Error for Error{}
#[derive(Serialize,Deserialize)]
#[serde(deny_unknown_fields)]
struct Request{schema:u32,uid:u32}
pub(super) fn selection(bytes:&[u8],service:u32)->Result<u32,Error>{
    if bytes.is_empty()||bytes.len()>REQUEST_LIMIT{return Err(Error::Identity);}
    let value:Request=serde_json::from_slice(bytes).map_err(|_|Error::Identity)?;
    if value.schema!=1||!id(value.uid)||value.uid==service||serde_json::to_vec(&value).map_err(|_|Error::Identity)?!=bytes{return Err(Error::Identity);}Ok(value.uid)
}
fn id(value:u32)->bool{value>0&&value<=i32::MAX as u32}
fn number(value:&str)->Result<u32,Error>{
    if value.is_empty()||value.len()>10||value.starts_with('0')||!value.bytes().all(|b|b.is_ascii_digit()){return Err(Error::Record);}
    value.parse().ok().filter(|n|id(*n)).ok_or(Error::Record)
}
fn text(value:&str)->bool{!value.is_empty()&&value.len()<=MAX_TEXT&&!value.chars().any(char::is_control)}
#[derive(Clone,Debug,PartialEq,Eq)]
pub(super) struct Identity{uid:u32,gid:u32,guid:uuid::Uuid,name:String,authority:String}
impl Identity{
    pub(super) fn uid(&self)->u32{self.uid}
    pub(super) fn gid(&self)->u32{self.gid}
    pub(super) fn digest(&self)->[u8;32]{super::policy::digest(b"milvago.macos.review-user.v1",&[&self.uid.to_be_bytes(),&self.gid.to_be_bytes(),self.guid.as_bytes(),self.name.as_bytes(),self.authority.as_bytes()])}
    #[cfg(test)]
    pub(super) fn fixture(uid:u32,gid:u32,byte:u8)->Self{Self{uid,gid,guid:uuid::Uuid::from_bytes([byte;16]),name:format!("synthetic-{uid}"),authority:"/Local/Default".into()}}
}
#[derive(Clone,Copy,Debug,PartialEq,Eq,PartialOrd,Ord)]
enum Field{Name,Uid,Gid,Guid,Node}
struct Record{name:String,fields:BTreeMap<Field,Vec<String>>}
fn one(record:&Record,key:Field)->Result<&str,Error>{let values=record.fields.get(&key).ok_or(Error::Record)?;if values.len()!=1{return Err(Error::Record);}Ok(&values[0])}
fn validate(uid:u32,gid:u32,name:&str,record:&Record)->Result<Identity,Error>{
    if !id(uid)||!id(gid)||!text(name)||!text(&record.name)||record.fields.len()!=5{return Err(Error::Record);}
    for(field,values)in &record.fields{if values.is_empty()||values.len()>if *field==Field::Name{MAX_ALIASES}else{1}||values.iter().any(|s|!text(s)){return Err(Error::Record);}}
    let names=record.fields.get(&Field::Name).ok_or(Error::Record)?;
    if names.iter().collect::<std::collections::BTreeSet<_>>().len()!=names.len()||!names.iter().any(|s|s==name)||!names.contains(&record.name)
        ||number(one(record,Field::Uid)?)?!=uid||number(one(record,Field::Gid)?)?!=gid{return Err(Error::Record);}
    let raw=one(record,Field::Guid)?;
    if raw.len()!=36||!raw.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()}){return Err(Error::Record);}
    let guid=uuid::Uuid::parse_str(raw).map_err(|_|Error::Record)?;
    let authority=one(record,Field::Node)?;
    if guid.is_nil()||guid==uuid::Uuid::max()||!authority.starts_with('/'){return Err(Error::Record);}
    Ok(Identity{uid,gid,guid,name:name.into(),authority:authority.into()})
}
#[cfg(target_os="macos")]
#[path="review_user_native.rs"]
mod native;
pub(super) fn observe(uid:u32)->Result<Identity,Error>{
    #[cfg(target_os="macos")]{native::observe(uid)}
    #[cfg(not(target_os="macos"))]{let _=uid;Err(Error::Unavailable)}
}

#[cfg(test)]
mod tests{
    use super::*;
    fn row()->Record{Record{name:"synthetic".into(),fields:[(Field::Name,vec!["synthetic".into(),"alias".into()]),(Field::Uid,vec!["2000".into()]),(Field::Gid,vec!["2001".into()]),(Field::Guid,vec!["ab123456-1234-4321-abcd-0123456789ab".into()]),(Field::Node,vec!["/Local/Default".into()])].into_iter().collect()}}
    #[test]fn macos_review_user_selection_accepts_only_a_canonical_nonservice_uid(){
        assert_eq!(selection(b"{\"schema\":1,\"uid\":2000}",1000),Ok(2000));
        for bytes in [b"".as_slice(),b"\x89PNG",b"{}",b"null",b"{\"schema\":1,\"uid\":0}",b"{\"schema\":1,\"uid\":1000}",b"{\"uid\":2000,\"schema\":1}",b"{\"schema\":1,\"uid\":2000}\n",b"{\"schema\":1,\"uid\":2000,\"uid\":2001}",b"{\"schema\":1,\"uid\":2000,\"path\":\"/other\"}"]{assert!(selection(bytes,1000).is_err());}
    }
    #[test]fn macos_review_user_selection_refuses_wrong_types_ranges_and_oversize(){
        for value in [serde_json::json!("2000"),serde_json::json!(-1),serde_json::json!(1.5),serde_json::json!(true),serde_json::json!({"image":"synthetic"}),serde_json::json!(2147483648u64),serde_json::Value::Null]{let bytes=format!("{{\"schema\":1,\"uid\":{value}}}");assert!(selection(bytes.as_bytes(),1000).is_err());}
        assert!(selection(&vec![b' ';REQUEST_LIMIT+1],1000).is_err());
    }
    #[test]fn macos_review_user_binds_uid_gid_record_guid_name_and_authority(){
        let a=validate(2000,2001,"synthetic",&row()).unwrap();assert_ne!(a.digest(),[0;32]);assert_eq!((a.uid(),a.gid()),(2000,2001));
        let mut b=row();b.fields.insert(Field::Node,vec!["/Active Directory/Synthetic/All Domains".into()]);assert_ne!(validate(2000,2001,"synthetic",&b).unwrap().digest(),a.digest());
    }
    #[test]fn macos_review_user_normalizes_guid_case_and_alias_order(){
        let a=validate(2000,2001,"synthetic",&row()).unwrap();let mut b=row();b.fields.get_mut(&Field::Name).unwrap().reverse();let original=b.fields[&Field::Guid][0].clone();b.fields.get_mut(&Field::Guid).unwrap()[0].make_ascii_uppercase();assert_ne!(b.fields[&Field::Guid][0],original);assert_eq!(validate(2000,2001,"synthetic",&b).unwrap(),a);
    }
    #[test]fn macos_review_user_requires_every_requested_field_and_one_scalar(){
        for key in [Field::Name,Field::Uid,Field::Gid,Field::Guid,Field::Node]{let mut b=row();b.fields.remove(&key);assert!(validate(2000,2001,"synthetic",&b).is_err());let mut b=row();b.fields.get_mut(&key).unwrap().clear();assert!(validate(2000,2001,"synthetic",&b).is_err());if key!=Field::Name{let mut b=row();let first=b.fields[&key][0].clone();b.fields.get_mut(&key).unwrap().push(first);assert!(validate(2000,2001,"synthetic",&b).is_err());}}
    }
    #[test]fn macos_review_user_refuses_uid_gid_mismatch_and_noncanonical_numbers(){
        for(key,value)in [(Field::Uid,"02000"),(Field::Gid,"0"),(Field::Uid,"2002"),(Field::Gid,"2002"),(Field::Uid,"2147483648"),(Field::Uid,"-1"),(Field::Gid,"2001 ")]{let mut b=row();b.fields.insert(key,vec![value.into()]);assert!(validate(2000,2001,"synthetic",&b).is_err());}
    }
    #[test]fn macos_review_user_refuses_placeholder_or_malformed_guids(){
        for value in ["00000000-0000-0000-0000-000000000000","ffffffff-ffff-ffff-ffff-ffffffffffff","11111111222243338444555555555555","bad"]{let mut b=row();b.fields.insert(Field::Guid,vec![value.into()]);assert!(validate(2000,2001,"synthetic",&b).is_err());}
    }
    #[test]fn macos_review_user_refuses_ambiguous_or_unbounded_aliases(){
        for names in [vec!["synthetic";2],vec!["foreign"],vec!["synthetic";MAX_ALIASES+1]]{let mut b=row();b.fields.insert(Field::Name,names.into_iter().map(Into::into).collect());assert!(validate(2000,2001,"synthetic",&b).is_err());}
        let mut b=row();b.name="foreign".into();assert!(validate(2000,2001,"synthetic",&b).is_err());
    }
    #[test]fn macos_review_user_accepts_bounded_unicode_without_using_it_as_a_path(){
        let mut b=row();b.name="synthétique".into();b.fields.insert(Field::Name,vec![b.name.clone()]);assert!(validate(2000,2001,&b.name,&b).is_ok());
        for name in ["synthetic\0","synthetic\n",&"x".repeat(MAX_TEXT+1)]{let mut b=row();b.name=name.into();b.fields.insert(Field::Name,vec![name.into()]);assert!(validate(2000,2001,name,&b).is_err());}
    }
    #[test]fn macos_review_user_rejects_empty_or_malformed_authority(){for value in ["","relative","/Local/Default\0",&"/".repeat(MAX_TEXT+1)]{let mut b=row();b.fields.insert(Field::Node,vec![value.into()]);assert!(validate(2000,2001,"synthetic",&b).is_err());}}
    #[test]fn macos_review_user_digest_changes_when_an_account_is_recycled(){let a=Identity::fixture(2000,2001,21);assert_ne!(a.digest(),Identity::fixture(2000,2001,22).digest());assert_ne!(a.digest(),Identity::fixture(2000,2002,21).digest());}
    #[cfg(not(target_os="macos"))]
    #[test]fn macos_review_user_portable_build_does_not_invent_native_identity(){assert_eq!(observe(2000),Err(Error::Unavailable));}
}
