//! Local disabled service-account profile. Observation is not creation authority.
use std::collections::BTreeMap;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub(super) enum Error{Profile,Unavailable}
impl std::fmt::Display for Error{fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{write!(f,"macOS local service account is not verified")}}
impl std::error::Error for Error{}
#[derive(Clone,Copy,PartialEq,Eq)]
enum Kind{User,Group}
#[derive(Clone,Copy,PartialEq,Eq,PartialOrd,Ord)]
enum Field{Name,Uid,Gid,Guid,Home,Shell,Authority,Node,Members,Membership,Nested}
#[derive(Clone,PartialEq,Eq)]
struct Record{kind:Kind,fields:BTreeMap<Field,Vec<String>>}
#[derive(Clone,PartialEq,Eq)]
struct Profile{uid:u32,gid:u32,user:uuid::Uuid,group:uuid::Uuid}
const NODE:&str="/Local/Default";
const MAX_FIELDS:usize=16;
const MAX_VALUES:usize=2;
const MAX_TEXT:usize=128;
fn decoded(kind:Kind,count:isize,name:&str,fields:BTreeMap<Field,Vec<String>>)->Result<Record,Error>{
    if count<0||count as usize>MAX_FIELDS||count as usize!=fields.len(){return Err(Error::Profile);}
    let record=Record{kind,fields};if one(&record,Field::Name)?!=name{return Err(Error::Profile);}Ok(record)
}
fn one(record:&Record,key:Field)->Result<&str,Error>{
    let values=record.fields.get(&key).ok_or(Error::Profile)?;
    if values.len()!=1{return Err(Error::Profile);}Ok(&values[0])
}
fn id(text:&str)->Result<u32,Error>{
    if text.is_empty()||text.len()>10||!text.bytes().all(|b|b.is_ascii_digit())||text.starts_with('0'){return Err(Error::Profile);}
    text.parse::<u32>().ok().filter(|n|*n<=i32::MAX as u32).ok_or(Error::Profile)
}
fn guid(text:&str)->Result<uuid::Uuid,Error>{
    if text.len()!=36||!text.bytes().enumerate().all(|(i,b)|if matches!(i,8|13|18|23){b==b'-'}else{b.is_ascii_hexdigit()}){return Err(Error::Profile);}
    uuid::Uuid::parse_str(text).ok().filter(|v|!v.is_nil()&&*v!=uuid::Uuid::max()).ok_or(Error::Profile)
}
fn validate_record(record:&Record,kind:Kind,name:&str)->Result<(),Error>{
    if record.kind!=kind||record.fields.len()>MAX_FIELDS||record.fields.values().any(|v|v.len()>MAX_VALUES||v.iter().any(|s|s.len()>MAX_TEXT||!s.is_ascii()||s.chars().any(char::is_control))){return Err(Error::Profile);}
    let permitted=if kind==Kind::User{&[Field::Name,Field::Uid,Field::Gid,Field::Guid,Field::Home,Field::Shell,Field::Authority,Field::Node][..]}
        else{&[Field::Name,Field::Gid,Field::Guid,Field::Node,Field::Members,Field::Membership,Field::Nested][..]};
    if record.fields.keys().any(|key|!permitted.contains(key))||one(record,Field::Name)?!=name||one(record,Field::Node)?!=NODE{return Err(Error::Profile);}
    Ok(())
}
fn validate(uid:u32,gid:u32,user:&Record,group:&Record)->Result<Profile,Error>{
    if uid==0||gid==0||uid>i32::MAX as u32||gid>i32::MAX as u32{return Err(Error::Profile);}
    let name=format!("_milvago_{}",crate::extension_update::EDITION);
    validate_record(user,Kind::User,&name)?;validate_record(group,Kind::Group,&name)?;
    if id(one(user,Field::Uid)?)?!=uid||id(one(user,Field::Gid)?)?!=gid||id(one(group,Field::Gid)?)?!=gid
        ||one(user,Field::Home)?!="/var/empty"||one(user,Field::Shell)?!="/usr/bin/false"
        ||one(user,Field::Authority)?!=";DisabledUser;"{return Err(Error::Profile);}
    for field in [Field::Members,Field::Membership,Field::Nested]{if group.fields.get(&field).is_some_and(|v|!v.is_empty()){return Err(Error::Profile);}}
    let user=guid(one(user,Field::Guid)?)?;let group=guid(one(group,Field::Guid)?)?;
    if user==group{return Err(Error::Profile);}Ok(Profile{uid,gid,user,group})
}

// A minimal local identity projection for an authenticated lifecycle App. It
// never requests home, shell, credentials or the disabled service profile.
fn lifecycle_owner_identity(uid:u32,count:isize,fields:BTreeMap<Field,Vec<String>>)->Result<uuid::Uuid,Error>{
    if uid==u32::MAX||count!=3||fields.len()!=3
        ||fields.keys().any(|f|!matches!(f,Field::Uid|Field::Guid|Field::Node))
        ||fields.values().any(|v|v.len()!=1||v[0].len()>MAX_TEXT||!v[0].is_ascii()||v[0].chars().any(char::is_control)){return Err(Error::Profile);}
    let record=Record{kind:Kind::User,fields};
    if one(&record,Field::Uid)?!=uid.to_string()||one(&record,Field::Node)?!=NODE{return Err(Error::Profile);}
    guid(one(&record,Field::Guid)?)
}
#[cfg(target_os="macos")]
pub(super) fn lifecycle_owner(uid:u32,deadline:std::time::Instant)->crate::Result<uuid::Uuid>{Ok(native::lifecycle_owner(uid,deadline)?)}

/// Native local-record observation only. It does not prove who created the
/// records, password/hash absence or every authentication path on every OS.
pub(super) struct Observation{profile:Profile}
impl Observation{
    pub(super) fn uid(&self)->u32{self.profile.uid}
    pub(super) fn gid(&self)->u32{self.profile.gid}
    pub(super) fn record_ids(&self)->(uuid::Uuid,uuid::Uuid){(self.profile.user,self.profile.group)}
}
#[cfg(target_os="macos")]
#[path="install_macos_account_native.rs"]
mod native;
pub(super) fn observe(uid:u32,gid:u32)->Result<Observation,Error>{
    #[cfg(target_os="macos")]{native::observe(uid,gid).map(|profile|Observation{profile})}
    #[cfg(not(target_os="macos"))]{let _=(uid,gid);Err(Error::Unavailable)}
}

// The creation path never requests a password or changes an existing record.
fn creation_attributes(account: super::Account, kind: Kind) -> Result<Vec<(Field, String)>, Error> {
    account.validate().map_err(|_| Error::Profile)?;
    let mut fields = vec![(Field::Gid, account.gid.to_string()), (Field::Guid,
        if kind == Kind::User { account.user_record } else { account.group_record }.hyphenated().to_string())];
    if kind == Kind::User {
        fields.extend([(Field::Uid, account.uid.to_string()), (Field::Home, "/var/empty".into()),
            (Field::Shell, "/usr/bin/false".into()), (Field::Authority, ";DisabledUser;".into())]);
    }
    Ok(fields)
}

fn creation_nss_matches(present: super::account_create::Presence, users: [Option<bool>; 2], groups: [Option<bool>; 2]) -> bool {
    use super::account_create::Presence;
    users == (if present == Presence::Complete { [Some(true); 2] } else { [None; 2] })
        && groups == (if present == Presence::Empty { [None; 2] } else { [Some(true); 2] })
}

fn creation_nss_check(present: super::account_create::Presence, users: [Option<bool>; 2], groups: [Option<bool>; 2],
    gid: u32, supplementary: impl FnOnce() -> Result<Vec<i32>, Error>) -> Result<(), Error> {
    if gid == 0 || gid > i32::MAX as u32 || !creation_nss_matches(present, users, groups) { return Err(Error::Profile); }
    // Darwin can return [primary_gid, -1] for an absent user. OD membership
    // queries and NSS absence still apply before creation; supplementary groups
    // describe a user only after both local records exist. They are directory
    // memberships, not process credentials: Darwin adds implicit memberships.
    // Explicit OD memberships remain forbidden; service startup separately
    // requires a fresh setgroups/setgid/setuid transition in this process.
    if present != super::account_create::Presence::Complete { return Ok(()); }
    let groups = supplementary()?;
    if !(1..=64).contains(&groups.len()) || !groups.contains(&(gid as i32))
        || groups.iter().any(|value| *value <= 0)
        || groups.iter().enumerate().any(|(index,value)| groups[..index].contains(value)) { return Err(Error::Profile); }
    Ok(())
}

// The pointer must come from a successful NSS lookup and contain at least its
// terminating pointer when non-null; the backing char buffer may be unaligned.
unsafe fn creation_nss_group_members_empty(members: *mut *mut std::ffi::c_char) -> bool {
    members.is_null() || unsafe { members.read_unaligned().is_null() }
}

#[cfg(test)]
#[path="install_macos_account_membership_tests.rs"]
mod membership_tests;

#[cfg(target_os = "macos")]
pub(super) fn creation_backend(deadline: std::time::Instant) -> crate::Result<impl super::account_create::Backend> {
    Ok(native::Creator::new(deadline)?)
}

fn may_read(users: [u32; 2], groups: [u32; 2], uid: u32, gid: u32) -> bool {
    uid != 0 && gid != 0 && uid <= i32::MAX as u32 && gid <= i32::MAX as u32
        && (users == [0; 2] || users == [uid; 2] && groups == [gid; 2])
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn macos_account_profile_creation_checks_both_nss_names_and_ids_before_each_stage() {
        use super::super::account_create::Presence;
        for stage in [Presence::Empty, Presence::Group, Presence::Complete] {
            let users = if stage == Presence::Complete { [Some(true); 2] } else { [None; 2] };
            let groups = if stage == Presence::Empty { [None; 2] } else { [Some(true); 2] };
            assert!(creation_nss_matches(stage, users, groups));
            for side in 0..2 { for index in 0..2 { for changed in [None, Some(false), Some(true)] {
                let (mut u, mut g) = (users, groups); let target = if side == 0 { &mut u } else { &mut g };
                if target[index] == changed { continue; } target[index] = changed;
                assert!(!creation_nss_matches(stage, u, g));
            } } }
        }
    }
    #[test]
    fn macos_account_profile_creation_attributes_produce_only_the_disabled_service_pair() {
        let account = super::super::Account { uid: 1000, gid: 1001,
            user_record: uuid::Uuid::from_bytes([17; 16]), group_record: uuid::Uuid::from_bytes([18; 16]) };
        let record = |kind| {
            let mut fields: BTreeMap<_, _> = creation_attributes(account, kind).unwrap().into_iter().map(|(key,value)| (key,vec![value])).collect();
            fields.insert(Field::Name, vec![format!("_milvago_{}", crate::extension_update::EDITION)]);
            fields.insert(Field::Node, vec![NODE.into()]);
            Record { kind, fields }
        };
        let user = record(Kind::User); let group = record(Kind::Group);
        let profile = validate(1000, 1001, &user, &group).unwrap();
        assert!(profile.user == account.user_record && profile.group == account.group_record);
        assert_eq!(one(&user, Field::Authority).unwrap(), ";DisabledUser;");
        assert_eq!(one(&user, Field::Shell).unwrap(), "/usr/bin/false");
        assert_eq!(one(&user, Field::Home).unwrap(), "/var/empty");
        assert_eq!(user.fields.len(), 8); assert_eq!(group.fields.len(), 4);
    }
    #[test]
    fn macos_account_profile_creation_refuses_reserved_and_aliased_record_identities() {
        let account = super::super::Account { uid: 1000, gid: 1001,
            user_record: uuid::Uuid::from_bytes([17; 16]), group_record: uuid::Uuid::from_bytes([18; 16]) };
        for invalid in [super::super::Account { uid: 0, ..account }, super::super::Account { gid: u32::MAX, ..account },
            super::super::Account { user_record: uuid::Uuid::nil(), ..account }, super::super::Account { group_record: account.user_record, ..account }]
        { for kind in [Kind::User, Kind::Group] { assert!(creation_attributes(invalid, kind).is_err()); } }
    }
    fn records()->(Record,Record){
        let name=format!("_milvago_{}",crate::extension_update::EDITION);
        let row=|kind,fields:Vec<(Field,&str)>|Record{kind,fields:fields.into_iter().map(|(k,v)|(k,vec![v.into()])).collect()};
        (row(Kind::User,vec![(Field::Name,&name),(Field::Uid,"1000"),(Field::Gid,"1001"),(Field::Guid,"11111111-2222-4333-8444-555555555555"),(Field::Home,"/var/empty"),(Field::Shell,"/usr/bin/false"),(Field::Authority,";DisabledUser;"),(Field::Node,NODE)]),
         row(Kind::Group,vec![(Field::Name,&name),(Field::Gid,"1001"),(Field::Guid,"aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee"),(Field::Node,NODE)]))
    }
    #[test]fn macos_account_profile_requires_the_complete_local_disabled_pair(){let(u,g)=records();let p=validate(1000,1001,&u,&g).unwrap();assert_eq!((p.uid,p.gid),(1000,1001));assert_ne!(p.user,p.group);}
    #[test]
    fn macos_account_profile_reader_is_root_or_the_exact_service_identity() {
        assert!(may_read([0, 0], [80, 0], 1000, 1001));
        assert!(may_read([1000, 1000], [1001, 1001], 1000, 1001));
        for (users, groups) in [
            ([0, 1000], [1001, 1001]), ([1000, 0], [1001, 1001]),
            ([1002, 1002], [1001, 1001]), ([1000, 1000], [1002, 1001]),
            ([1000, 1000], [1001, 1002]),
        ] {
            assert!(!may_read(users, groups, 1000, 1001));
        }
        for (uid, gid) in [(0, 1001), (1000, 0), (u32::MAX, 1001), (1000, u32::MAX)] {
            assert!(!may_read([0, 0], [0, 0], uid, gid));
        }
    }
    #[test]fn macos_account_profile_decoder_refuses_unrequested_native_attributes(){
        let(u,g)=records();let name=one(&u,Field::Name).unwrap();
        let good=decoded(Kind::User,u.fields.len()as isize,name,u.fields.clone()).unwrap();assert!(validate(1000,1001,&good,&g).is_ok());
        for count in [-1,0,u.fields.len()as isize-1,u.fields.len()as isize+1,MAX_FIELDS as isize+1]{assert!(decoded(Kind::User,count,name,u.fields.clone()).is_err());}
        assert!(decoded(Kind::User,u.fields.len()as isize,"_foreign",u.fields.clone()).is_err());
    }
    #[test]fn macos_account_profile_refuses_missing_or_repeated_required_fields(){
        let(u,g)=records();for side in 0..2{for key in if side==0{u.fields.keys().copied().collect::<Vec<_>>()}else{g.fields.keys().copied().collect()}{
            for duplicated in [false,true]{let(mut a,mut b)=(u.clone(),g.clone());let row=if side==0{&mut a}else{&mut b};if duplicated{let first=row.fields[&key][0].clone();row.fields.get_mut(&key).unwrap().push(first);}else{row.fields.remove(&key);}assert!(validate(1000,1001,&a,&b).is_err());}
        }}
    }
    #[test]fn macos_account_profile_refuses_names_aliases_realm_shell_and_authority_changes(){
        let(u,g)=records();for(key,value)in[(Field::Name,"_foreign"),(Field::Home,"/Users/service"),(Field::Shell,"/bin/sh"),(Field::Authority,";ShadowHash;"),(Field::Authority,";DisabledUser;;ShadowHash;"),(Field::Authority,""),(Field::Node,"/Search"),(Field::Node,"/LDAPv3/control.invalid")]{let mut a=u.clone();a.fields.insert(key,vec![value.into()]);assert!(validate(1000,1001,&a,&g).is_err());}
        let mut a=u.clone();a.fields.get_mut(&Field::Name).unwrap().push("alias".into());assert!(validate(1000,1001,&a,&g).is_err());
    }
    #[test]fn macos_account_profile_refuses_noncanonical_or_mismatched_account_ids(){
        let(u,g)=records();for text in ["0","01000","-1","1.5","2147483648","4294967295","1000 ","image"]{let mut a=u.clone();a.fields.insert(Field::Uid,vec![text.into()]);assert!(validate(1000,1001,&a,&g).is_err());}
        for(uid,gid)in[(0,1001),(1000,0),(1002,1001),(1000,1002),(u32::MAX,1001)]{assert!(validate(uid,gid,&u,&g).is_err());}
        let mut bad_user=u.clone();bad_user.fields.insert(Field::Gid,vec!["1002".into()]);assert!(validate(1000,1001,&bad_user,&g).is_err());
        let mut bad_group=g.clone();bad_group.fields.insert(Field::Gid,vec!["1002".into()]);assert!(validate(1000,1001,&u,&bad_group).is_err());
        let maximum=i32::MAX.to_string();let mut high_user=u.clone();let mut high_group=g.clone();
        high_user.fields.insert(Field::Uid,vec![maximum.clone()]);high_user.fields.insert(Field::Gid,vec![maximum.clone()]);high_group.fields.insert(Field::Gid,vec![maximum]);
        assert!(validate(i32::MAX as u32,i32::MAX as u32,&high_user,&high_group).is_ok());
    }
    #[test]fn macos_account_profile_guids_are_bounded_distinct_record_identities(){
        let(u,g)=records();for text in ["00000000-0000-0000-0000-000000000000","ffffffff-ffff-ffff-ffff-ffffffffffff","11111111222243338444555555555555","urn:uuid:11111111-2222-4333-8444-555555555555","bad"]{let mut a=u.clone();a.fields.insert(Field::Guid,vec![text.into()]);assert!(validate(1000,1001,&a,&g).is_err());}
        let mut b=g.clone();b.fields.insert(Field::Guid,u.fields[&Field::Guid].clone());assert!(validate(1000,1001,&u,&b).is_err());
        let mut upper=g.clone();upper.fields.get_mut(&Field::Guid).unwrap()[0].make_ascii_uppercase();assert_eq!(validate(1000,1001,&u,&g).unwrap().group,validate(1000,1001,&u,&upper).unwrap().group);
    }
    #[test]fn macos_account_profile_refuses_group_members_and_nested_groups(){
        let(u,g)=records();for field in [Field::Members,Field::Membership,Field::Nested]{let mut b=g.clone();b.fields.insert(field,vec!["foreign".into()]);assert!(validate(1000,1001,&u,&b).is_err());b.fields.insert(field,Vec::new());assert!(validate(1000,1001,&u,&b).is_ok());}
    }
    #[test]fn macos_account_profile_refuses_foreign_record_types_and_unbounded_values(){
        let(u,g)=records();for which in 0..5{let mut a=u.clone();match which{0=>a.kind=Kind::Group,1=>{a.fields.insert(Field::Nested,Vec::new());},2=>{a.fields.insert(Field::Name,vec!["x".repeat(MAX_TEXT+1)]);},3=>{a.fields.insert(Field::Authority,vec![";DisabledUser;\0".into()]);},_=>{a.fields.insert(Field::Name,vec!["é".into()]);}}assert!(validate(1000,1001,&a,&g).is_err());}
    }
    #[cfg(not(target_os="macos"))]
    #[test]fn macos_account_profile_has_no_portable_native_observation(){assert!(matches!(observe(1000,1001),Err(Error::Unavailable)));}
}

#[cfg(test)]
mod lifecycle_owner_tests{
    use super::*;
    fn fields(uid:u32)->BTreeMap<Field,Vec<String>>{BTreeMap::from([(Field::Uid,vec![uid.to_string()]),(Field::Guid,vec![uuid::Uuid::from_bytes([8;16]).to_string()]),(Field::Node,vec![NODE.into()])])}
    #[test]fn proxy_network_owners_local_projection_preserves_root_and_regular_account_incarnations(){
        for uid in [0,501,90000,u32::MAX-1]{assert_eq!(lifecycle_owner_identity(uid,3,fields(uid)).unwrap(),uuid::Uuid::from_bytes([8;16]));}
        assert!(lifecycle_owner_identity(u32::MAX,3,fields(u32::MAX)).is_err());
    }
    #[test]fn proxy_network_owners_local_projection_refuses_extra_credential_attributes_and_ambiguity(){
        for count in [-1,0,2,4,99]{assert!(lifecycle_owner_identity(501,count,fields(501)).is_err());}
        for field in [Field::Home,Field::Authority,Field::Name]{let mut f=fields(501);f.insert(field,vec!["synthetic".into()]);assert!(lifecycle_owner_identity(501,4,f).is_err());}
        for field in [Field::Uid,Field::Guid,Field::Node]{for values in [Vec::new(),vec!["a".into(),"b".into()],vec!["x".repeat(MAX_TEXT+1)]]{let mut f=fields(501);f.insert(field,values);assert!(lifecycle_owner_identity(501,3,f).is_err());}}
    }
    #[test]fn proxy_network_owners_local_projection_refuses_aliases_foreign_nodes_and_invalid_guids(){
        for(field,value)in [(Field::Uid,"0501"),(Field::Uid,"502"),(Field::Uid,"+501"),(Field::Node,"/Search"),(Field::Node,"/LDAPv3/synthetic"),(Field::Guid,"00000000-0000-0000-0000-000000000000"),(Field::Guid,"ffffffff-ffff-ffff-ffff-ffffffffffff"),(Field::Guid,"image/png"),(Field::Guid,"a\0b")]{let mut f=fields(501);f.insert(field,vec![value.into()]);assert!(lifecycle_owner_identity(501,3,f).is_err());}
    }
}
