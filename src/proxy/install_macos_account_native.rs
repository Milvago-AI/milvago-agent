//! Fixed local OpenDirectory observations and a separate Root-only creator.
//! The creator never modifies an existing record or invokes credential APIs.
use super::*;
use core_foundation::{base::{CFTypeRef,CFGetTypeID,CFRelease,TCFType},string::{CFString,CFStringRef,CFStringGetLength,CFStringGetCString,CFStringGetTypeID,kCFStringEncodingUTF8},
    array::{CFArray,CFArrayGetCount,CFArrayGetValueAtIndex,CFArrayGetTypeID},dictionary::{CFDictionary,CFDictionaryGetCount,CFDictionaryGetValue,CFDictionaryGetTypeID}};
type Ref=CFTypeRef;
#[link(name="OpenDirectory",kind="framework")]
unsafe extern "C"{
    fn ODSessionGetTypeID()->usize;
    fn ODSessionCreate(allocator:Ref,options:Ref,error:*mut Ref)->Ref;
    fn ODNodeGetTypeID()->usize;
    fn ODNodeCreateWithName(allocator:Ref,session:Ref,name:CFStringRef,error:*mut Ref)->Ref;
    fn ODNodeGetName(node:Ref)->CFStringRef;
    fn ODQueryGetTypeID()->usize;
    fn ODQueryCreateWithNode(allocator:Ref,node:Ref,record_type:Ref,attribute:CFStringRef,kind:u32,value:Ref,attributes:Ref,maximum:isize,error:*mut Ref)->Ref;
    fn ODQueryCopyResults(query:Ref,allow_partial:bool,error:*mut Ref)->Ref;
    fn ODRecordGetTypeID()->usize;
    fn ODRecordGetRecordName(record:Ref)->CFStringRef;
    fn ODRecordGetRecordType(record:Ref)->CFStringRef;
    fn ODRecordCopyDetails(record:Ref,attributes:Ref,error:*mut Ref)->Ref;
    fn ODNodeCreateRecord(node:Ref,record_type:Ref,name:CFStringRef,attributes:Ref,error:*mut Ref)->Ref;
    fn ODRecordSynchronize(record:Ref,error:*mut Ref)->bool;
    static kODRecordTypeUsers:CFStringRef;
    static kODRecordTypeGroups:CFStringRef;
    static kODAttributeTypeRecordName:CFStringRef;
    static kODAttributeTypeUniqueID:CFStringRef;
    static kODAttributeTypePrimaryGroupID:CFStringRef;
    static kODAttributeTypeGUID:CFStringRef;
    static kODAttributeTypeNFSHomeDirectory:CFStringRef;
    static kODAttributeTypeUserShell:CFStringRef;
    static kODAttributeTypeAuthenticationAuthority:CFStringRef;
    static kODAttributeTypeMetaNodeLocation:CFStringRef;
    static kODAttributeTypeGroupMembers:CFStringRef;
    static kODAttributeTypeGroupMembership:CFStringRef;
    static kODAttributeTypeNestedGroups:CFStringRef;
}
struct Owned(Ref);
impl Drop for Owned{fn drop(&mut self){unsafe{CFRelease(self.0)}}}
fn owned(value:Ref,error:Ref,kind:usize)->Result<Owned,Error>{
    if !error.is_null(){unsafe{CFRelease(error);if !value.is_null(){CFRelease(value);}}return Err(Error::Profile);}
    if value.is_null(){return Err(Error::Profile);}let result=Owned(value);
    if unsafe{CFGetTypeID(value)}!=kind{return Err(Error::Profile);}Ok(result)
}
fn text(value:Ref)->Result<String,Error>{
    if value.is_null()||unsafe{CFGetTypeID(value)}!=unsafe{CFStringGetTypeID()}{return Err(Error::Profile);}
    let length=unsafe{CFStringGetLength(value.cast())};
    if length<0||length as usize>MAX_TEXT{return Err(Error::Profile);}
    let mut bytes=[0i8;MAX_TEXT+1];
    if unsafe{CFStringGetCString(value.cast(),bytes.as_mut_ptr(),bytes.len()as isize,kCFStringEncodingUTF8)}==0{return Err(Error::Profile);}
    let raw=unsafe{std::ffi::CStr::from_ptr(bytes.as_ptr())}.to_bytes();
    // Exact ASCII length also refuses an embedded NUL truncated by CStr.
    if raw.len()!=length as usize||!raw.is_ascii(){return Err(Error::Profile);}
    String::from_utf8(raw.to_vec()).map_err(|_|Error::Profile)
}
fn key(field:Field)->CFStringRef{unsafe{match field{
    Field::Name=>kODAttributeTypeRecordName,Field::Uid=>kODAttributeTypeUniqueID,Field::Gid=>kODAttributeTypePrimaryGroupID,
    Field::Guid=>kODAttributeTypeGUID,Field::Home=>kODAttributeTypeNFSHomeDirectory,Field::Shell=>kODAttributeTypeUserShell,
    Field::Authority=>kODAttributeTypeAuthenticationAuthority,Field::Node=>kODAttributeTypeMetaNodeLocation,
    Field::Members=>kODAttributeTypeGroupMembers,Field::Membership=>kODAttributeTypeGroupMembership,Field::Nested=>kODAttributeTypeNestedGroups,
}}}
fn fields(kind:Kind)->&'static[Field]{if kind==Kind::User{&[Field::Name,Field::Uid,Field::Gid,Field::Guid,Field::Home,Field::Shell,Field::Authority,Field::Node]}
    else{&[Field::Name,Field::Gid,Field::Guid,Field::Node,Field::Members,Field::Membership,Field::Nested]}}
fn attributes(kind:Kind)->Result<CFArray<CFString>,Error>{
    let mut strings=Vec::new();for field in fields(kind){let p=key(*field);text(p.cast())?;strings.push(unsafe{CFString::wrap_under_get_rule(p)});}
    Ok(CFArray::from_CFTypes(&strings))
}
fn record_type(kind:Kind)->CFStringRef{unsafe{if kind==Kind::User{kODRecordTypeUsers}else{kODRecordTypeGroups}}}
fn decode(record:Ref,kind:Kind,attrs:Ref)->Result<Record,Error>{
    if record.is_null()||unsafe{CFGetTypeID(record)}!=unsafe{ODRecordGetTypeID()}{return Err(Error::Profile);}
    if text(unsafe{ODRecordGetRecordType(record)}.cast())?!=text(record_type(kind).cast())?{return Err(Error::Profile);}
    let name=text(unsafe{ODRecordGetRecordName(record)}.cast())?;
    let mut error=std::ptr::null();let raw=unsafe{ODRecordCopyDetails(record,attrs,&mut error)};
    let details=owned(raw,error,unsafe{CFDictionaryGetTypeID()})?;
    let count=unsafe{CFDictionaryGetCount(details.0.cast())};if count<0||count as usize>MAX_FIELDS{return Err(Error::Profile);}
    let mut values=BTreeMap::new();
    for field in fields(kind){
        let value=unsafe{CFDictionaryGetValue(details.0.cast(),key(*field).cast())};
        if value.is_null(){if matches!(field,Field::Members|Field::Membership|Field::Nested){continue;}return Err(Error::Profile);}
        if unsafe{CFGetTypeID(value)}!=unsafe{CFArrayGetTypeID()}{return Err(Error::Profile);}
        let n=unsafe{CFArrayGetCount(value.cast())};if n<0||n as usize>MAX_VALUES{return Err(Error::Profile);}
        let mut strings=Vec::new();for i in 0..n{strings.push(text(unsafe{CFArrayGetValueAtIndex(value.cast(),i)})?);}values.insert(*field,strings);
    }
    decoded(kind,count,&name,values)
}
fn optional_query(node:&Owned,kind:Kind,field:Field,value:&str)->Result<Option<Record>,Error>{
    let attrs=attributes(kind)?;let value=CFString::new(value);let mut error=std::ptr::null();
    let raw=unsafe{ODQueryCreateWithNode(std::ptr::null(),node.0,record_type(kind).cast(),key(field),0x2001,value.as_CFTypeRef(),attrs.as_CFTypeRef(),2,&mut error)};
    let query=owned(raw,error,unsafe{ODQueryGetTypeID()})?;let mut error=std::ptr::null();
    let raw=unsafe{ODQueryCopyResults(query.0,false,&mut error)};
    let rows=owned(raw,error,unsafe{CFArrayGetTypeID()})?;
    // Two results are enough to establish ambiguity, never a successful cap.
    match unsafe{CFArrayGetCount(rows.0.cast())}{
        0=>Ok(None),
        1=>decode(unsafe{CFArrayGetValueAtIndex(rows.0.cast(),0)},kind,attrs.as_CFTypeRef()).map(Some),
        _=>Err(Error::Profile),
    }
}
fn query(node:&Owned,kind:Kind,field:Field,value:&str)->Result<Record,Error>{
    optional_query(node,kind,field,value)?.ok_or(Error::Profile)
}
pub(super) fn lifecycle_owner(uid:u32,deadline:std::time::Instant)->Result<uuid::Uuid,Error>{
    if uid==u32::MAX{return Err(Error::Profile);}
    // Only the node/clock holder is shared with the creator. This projection
    // calls no record creation, synchronization or credential operation.
    let scope=Creator::new(deadline)?;scope.guard()?;
    let selected=[Field::Uid,Field::Guid,Field::Node];
    let strings:Vec<_>=selected.iter().map(|f|unsafe{CFString::wrap_under_get_rule(key(*f))}).collect();
    let attrs=CFArray::from_CFTypes(&strings);let value=CFString::new(&uid.to_string());let mut error=std::ptr::null();
    let raw=unsafe{ODQueryCreateWithNode(std::ptr::null(),scope.node.0,record_type(Kind::User).cast(),key(Field::Uid),0x2001,value.as_CFTypeRef(),attrs.as_CFTypeRef(),2,&mut error)};
    let query=owned(raw,error,unsafe{ODQueryGetTypeID()})?;scope.guard()?;let mut error=std::ptr::null();
    let raw=unsafe{ODQueryCopyResults(query.0,false,&mut error)};
    let rows=owned(raw,error,unsafe{CFArrayGetTypeID()})?;scope.guard()?;
    if unsafe{CFArrayGetCount(rows.0.cast())}!=1{return Err(Error::Profile);}
    let record=unsafe{CFArrayGetValueAtIndex(rows.0.cast(),0)};
    if record.is_null()||unsafe{CFGetTypeID(record)}!=unsafe{ODRecordGetTypeID()}
        ||text(unsafe{ODRecordGetRecordType(record)}.cast())?!=text(record_type(Kind::User).cast())?{return Err(Error::Profile);}
    let mut error=std::ptr::null();let raw=unsafe{ODRecordCopyDetails(record,attrs.as_CFTypeRef(),&mut error)};
    let details=owned(raw,error,unsafe{CFDictionaryGetTypeID()})?;scope.guard()?;
    let count=unsafe{CFDictionaryGetCount(details.0.cast())};if count!=3{return Err(Error::Profile);}
    let mut fields=BTreeMap::new();
    for field in selected{
        let value=unsafe{CFDictionaryGetValue(details.0.cast(),key(field).cast())};
        if value.is_null()||unsafe{CFGetTypeID(value)}!=unsafe{CFArrayGetTypeID()}||unsafe{CFArrayGetCount(value.cast())}!=1{return Err(Error::Profile);}
        fields.insert(field,vec![text(unsafe{CFArrayGetValueAtIndex(value.cast(),0)})?]);
    }
    let guid=lifecycle_owner_identity(uid,count,fields)?;scope.guard()?;Ok(guid)
}

pub(super) fn observe(uid:u32,gid:u32)->Result<Profile,Error>{
    let users = [unsafe { libc::getuid() }, unsafe { libc::geteuid() }];
    let groups = [unsafe { libc::getgid() }, unsafe { libc::getegid() }];
    if !may_read(users, groups, uid, gid) { return Err(Error::Profile); }
    let mut error=std::ptr::null();let raw=unsafe{ODSessionCreate(std::ptr::null(),std::ptr::null(),&mut error)};
    let session=owned(raw,error,unsafe{ODSessionGetTypeID()})?;
    let name=CFString::new(NODE);let mut error=std::ptr::null();
    let raw=unsafe{ODNodeCreateWithName(std::ptr::null(),session.0,name.as_concrete_TypeRef(),&mut error)};
    let node=owned(raw,error,unsafe{ODNodeGetTypeID()})?;
    if text(unsafe{ODNodeGetName(node.0)}.cast())?!=NODE{return Err(Error::Profile);}
    let name=format!("_milvago_{}",crate::extension_update::EDITION);
    let user=query(&node,Kind::User,Field::Name,&name)?;let group=query(&node,Kind::Group,Field::Name,&name)?;
    let profile=validate(uid,gid,&user,&group)?;
    let user_by_id=query(&node,Kind::User,Field::Uid,&uid.to_string())?;
    let group_by_id=query(&node,Kind::Group,Field::Gid,&gid.to_string())?;
    let user_by_guid=query(&node,Kind::User,Field::Guid,one(&user,Field::Guid)?)?;
    let group_by_guid=query(&node,Kind::Group,Field::Guid,one(&group,Field::Guid)?)?;
    if validate(uid,gid,&user_by_id,&group_by_id)?!=profile||validate(uid,gid,&user_by_guid,&group_by_guid)?!=profile
        ||text(unsafe{ODNodeGetName(node.0)}.cast())?!=NODE{return Err(Error::Profile);}
    Ok(profile)
}

pub(super) struct Creator { node: Owned, _session: Owned, deadline: std::time::Instant }
impl Creator {
    pub(super) fn new(deadline: std::time::Instant) -> Result<Self, Error> {
        if std::time::Instant::now() >= deadline || unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0 { return Err(Error::Profile); }
        let mut error = std::ptr::null();
        let raw = unsafe { ODSessionCreate(std::ptr::null(), std::ptr::null(), &mut error) };
        let session = owned(raw, error, unsafe { ODSessionGetTypeID() })?;
        let name = CFString::new(NODE); let mut error = std::ptr::null();
        let raw = unsafe { ODNodeCreateWithName(std::ptr::null(), session.0, name.as_concrete_TypeRef(), &mut error) };
        let node = owned(raw, error, unsafe { ODNodeGetTypeID() })?;
        let value = Self { _session: session, node, deadline }; value.guard()?; Ok(value)
    }
    fn guard(&self) -> Result<(), Error> {
        if std::time::Instant::now() >= self.deadline || unsafe { libc::getuid() } != 0 || unsafe { libc::geteuid() } != 0
            || text(unsafe { ODNodeGetName(self.node.0) }.cast())? != NODE
        { return Err(Error::Profile); }
        Ok(())
    }
    fn nss_user(&self, account: super::super::Account, by_name: bool) -> Result<Option<bool>, Error> {
        self.guard()?;
        let name = format!("_milvago_{}", crate::extension_update::EDITION);
        let name_c = std::ffi::CString::new(name.as_bytes()).map_err(|_| Error::Profile)?;
        let mut row = unsafe { std::mem::zeroed::<libc::passwd>() };
        let mut found = std::ptr::null_mut(); let mut bytes = [0u8; 16384];
        let status = unsafe { if by_name {
            libc::getpwnam_r(name_c.as_ptr(), &mut row, bytes.as_mut_ptr().cast(), bytes.len(), &mut found)
        } else {
            libc::getpwuid_r(account.uid, &mut row, bytes.as_mut_ptr().cast(), bytes.len(), &mut found)
        } };
        self.guard()?;
        if status != 0 { return Err(Error::Profile); }
        if found.is_null() { return Ok(None); }
        Ok(Some(row.pw_uid == account.uid && row.pw_gid == account.gid
            && nss_text(row.pw_name, &name) && nss_text(row.pw_dir, "/var/empty") && nss_text(row.pw_shell, "/usr/bin/false")))
    }
    fn nss_group(&self, account: super::super::Account, by_name: bool) -> Result<Option<bool>, Error> {
        self.guard()?;
        let name = format!("_milvago_{}", crate::extension_update::EDITION);
        let name_c = std::ffi::CString::new(name.as_bytes()).map_err(|_| Error::Profile)?;
        let mut row = unsafe { std::mem::zeroed::<libc::group>() };
        let mut found = std::ptr::null_mut(); let mut bytes = [0u8; 16384];
        let status = unsafe { if by_name {
            libc::getgrnam_r(name_c.as_ptr(), &mut row, bytes.as_mut_ptr().cast(), bytes.len(), &mut found)
        } else {
            libc::getgrgid_r(account.gid, &mut row, bytes.as_mut_ptr().cast(), bytes.len(), &mut found)
        } };
        self.guard()?;
        if status != 0 { return Err(Error::Profile); }
        if found.is_null() { return Ok(None); }
        Ok(Some(row.gr_gid == account.gid && nss_text(row.gr_name, &name)
            && unsafe { creation_nss_group_members_empty(row.gr_mem) }))
    }
    fn nss(&self, account: super::super::Account, present: super::super::account_create::Presence) -> Result<(), Error> {
        let users = [self.nss_user(account, true)?, self.nss_user(account, false)?];
        let groups = [self.nss_group(account, true)?, self.nss_group(account, false)?];
        creation_nss_check(present, users, groups, account.gid, || {
            let name = std::ffi::CString::new(format!("_milvago_{}", crate::extension_update::EDITION)).map_err(|_| Error::Profile)?;
            let mut groups = [0 as libc::c_int; 64]; let mut count = groups.len() as i32;
            self.guard()?;
            if unsafe { libc::getgrouplist(name.as_ptr(), account.gid as libc::c_int, groups.as_mut_ptr(), &mut count) } < 0
                || !(1..=groups.len() as i32).contains(&count) { return Err(Error::Profile); }
            self.guard()?;
            Ok(groups[..count as usize].to_vec())
        })?;
        self.guard()
    }
    fn inspect(&self, account: super::super::Account) -> Result<super::super::account_create::Presence, Error> {
        use super::super::account_create::Presence;
        account.validate().map_err(|_| Error::Profile)?; self.guard()?;
        let name = format!("_milvago_{}", crate::extension_update::EDITION);
        let user = optional_query(&self.node, Kind::User, Field::Name, &name)?;
        let group = optional_query(&self.node, Kind::Group, Field::Name, &name)?;
        for (kind, field, value, expected) in [
            (Kind::User, Field::Uid, account.uid.to_string(), &user),
            (Kind::User, Field::Guid, account.user_record.hyphenated().to_string(), &user),
            (Kind::User, Field::Gid, account.gid.to_string(), &user),
            (Kind::Group, Field::Gid, account.gid.to_string(), &group),
            (Kind::Group, Field::Guid, account.group_record.hyphenated().to_string(), &group),
        ] {
            if optional_query(&self.node, kind, field, &value)? != *expected { return Err(Error::Profile); }
        }
        if optional_query(&self.node, Kind::User, Field::Guid, &account.group_record.hyphenated().to_string())?.is_some()
            || optional_query(&self.node, Kind::Group, Field::Guid, &account.user_record.hyphenated().to_string())?.is_some()
        { return Err(Error::Profile); }
        // An unused name can still occur in another group's membership list.
        // Refuse inherited membership rather than rewriting another record.
        if optional_query(&self.node, Kind::Group, Field::Membership, &name)?.is_some() { return Err(Error::Profile); }
        for (field, guid) in [(Field::Members, account.user_record), (Field::Nested, account.group_record)] {
            for value in [guid.hyphenated().to_string(), guid.hyphenated().to_string().to_ascii_uppercase()] {
                if optional_query(&self.node, Kind::Group, field, &value)?.is_some() { return Err(Error::Profile); }
            }
        }
        let present = match (&user, &group) {
            (None, None) => Presence::Empty,
            (None, Some(group)) => {
                validate_record(group, Kind::Group, &name)?;
                if id(one(group, Field::Gid)?)? != account.gid || guid(one(group, Field::Guid)?)? != account.group_record
                    || [Field::Members, Field::Membership, Field::Nested].iter()
                        .any(|field| group.fields.get(field).is_some_and(|values| !values.is_empty()))
                { return Err(Error::Profile); }
                Presence::Group
            }
            (Some(user), Some(group)) => {
                let profile = validate(account.uid, account.gid, user, group)?;
                if profile.user != account.user_record || profile.group != account.group_record { return Err(Error::Profile); }
                let observed = super::super::Account::installed(account.uid).map_err(|_| Error::Profile)?;
                if observed != account { return Err(Error::Profile); }
                Presence::Complete
            }
            _ => return Err(Error::Profile),
        };
        self.nss(account, present)?;
        if optional_query(&self.node, Kind::User, Field::Name, &name)? != user
            || optional_query(&self.node, Kind::Group, Field::Name, &name)? != group
        { return Err(Error::Profile); }
        self.guard()?; Ok(present)
    }
    fn create(&self, account: super::super::Account, kind: Kind) -> Result<(), Error> {
        use super::super::account_create::Presence;
        self.guard()?;
        let expected = if kind == Kind::Group { Presence::Empty } else { Presence::Group };
        if self.inspect(account)? != expected { return Err(Error::Profile); }
        let fields = creation_attributes(account, kind)?;
        let mut entries = Vec::new();
        for (field, value) in fields {
            let key = unsafe { CFString::wrap_under_get_rule(key(field)) };
            entries.push((key, CFArray::from_CFTypes(&[CFString::new(&value)])));
        }
        let attributes = CFDictionary::from_CFType_pairs(&entries);
        let name = CFString::new(&format!("_milvago_{}", crate::extension_update::EDITION));
        self.guard()?; let mut error = std::ptr::null();
        let raw = unsafe { ODNodeCreateRecord(self.node.0, record_type(kind).cast(), name.as_concrete_TypeRef(), attributes.as_CFTypeRef(), &mut error) };
        let record = owned(raw, error, unsafe { ODRecordGetTypeID() })?;
        self.guard()?; let mut error = std::ptr::null();
        let synced = unsafe { ODRecordSynchronize(record.0, &mut error) };
        if !error.is_null() { unsafe { CFRelease(error); } return Err(Error::Profile); }
        if !synced { return Err(Error::Profile); }
        self.guard()
    }
}
fn nss_text(value: *const libc::c_char, expected: &str) -> bool {
    !value.is_null() && unsafe { libc::strnlen(value, expected.len() + 1) } == expected.len()
        && unsafe { std::slice::from_raw_parts(value.cast::<u8>(), expected.len()) } == expected.as_bytes()
}
impl super::super::account_create::Backend for Creator {
    fn inspect(&mut self, account: super::super::Account) -> crate::Result<super::super::account_create::Presence> {
        Ok(Creator::inspect(self, account)?)
    }
    fn create_group(&mut self, account: super::super::Account) -> crate::Result<()> { Ok(self.create(account, Kind::Group)?) }
    fn create_user(&mut self, account: super::super::Account) -> crate::Result<()> { Ok(self.create(account, Kind::User)?) }
}
