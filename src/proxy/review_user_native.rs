//! Observe the OS authentication lookup node and NSS independently. Only the
//! requested public identity attributes are read; no credential APIs are used.
use super::*;
use core_foundation::{base::{CFTypeRef,CFGetTypeID,CFRelease,TCFType,CFRange},string::{CFString,CFStringRef,CFStringGetLength,CFStringGetBytes,CFStringGetTypeID,kCFStringEncodingUTF8},
    array::{CFArray,CFArrayGetCount,CFArrayGetValueAtIndex,CFArrayGetTypeID},dictionary::{CFDictionaryGetCount,CFDictionaryGetValue,CFDictionaryGetTypeID}};
type Ref=CFTypeRef;
#[link(name="OpenDirectory",kind="framework")]
unsafe extern "C"{
    fn ODSessionGetTypeID()->usize;
    fn ODSessionCreate(allocator:Ref,options:Ref,error:*mut Ref)->Ref;
    fn ODNodeGetTypeID()->usize;
    fn ODNodeCreateWithNodeType(allocator:Ref,session:Ref,kind:u32,error:*mut Ref)->Ref;
    fn ODNodeGetName(node:Ref)->CFStringRef;
    fn ODQueryGetTypeID()->usize;
    fn ODQueryCreateWithNode(allocator:Ref,node:Ref,record_type:Ref,attribute:CFStringRef,kind:u32,value:Ref,attributes:Ref,maximum:isize,error:*mut Ref)->Ref;
    fn ODQueryCopyResults(query:Ref,allow_partial:bool,error:*mut Ref)->Ref;
    fn ODRecordGetTypeID()->usize;
    fn ODRecordGetRecordName(record:Ref)->CFStringRef;
    fn ODRecordGetRecordType(record:Ref)->CFStringRef;
    fn ODRecordCopyDetails(record:Ref,attributes:Ref,error:*mut Ref)->Ref;
    static kODRecordTypeUsers:CFStringRef;
    static kODAttributeTypeRecordName:CFStringRef;
    static kODAttributeTypeUniqueID:CFStringRef;
    static kODAttributeTypePrimaryGroupID:CFStringRef;
    static kODAttributeTypeGUID:CFStringRef;
    static kODAttributeTypeMetaNodeLocation:CFStringRef;
}
struct Owned(Ref);
impl Drop for Owned{fn drop(&mut self){unsafe{CFRelease(self.0)}}}
fn owned(value:Ref,error:Ref,kind:usize)->Result<Owned,Error>{
    if !error.is_null(){unsafe{CFRelease(error);if !value.is_null(){CFRelease(value);}}return Err(Error::Record);}
    if value.is_null(){return Err(Error::Record);}let result=Owned(value);if unsafe{CFGetTypeID(value)}!=kind{return Err(Error::Record);}Ok(result)
}
fn string(value:Ref)->Result<String,Error>{
    if value.is_null()||unsafe{CFGetTypeID(value)}!=unsafe{CFStringGetTypeID()}{return Err(Error::Record);}
    let length=unsafe{CFStringGetLength(value.cast())};if length<=0||length as usize>MAX_TEXT{return Err(Error::Record);}
    let mut bytes=[0u8;MAX_TEXT];let mut used=0;
    let converted=unsafe{CFStringGetBytes(value.cast(),CFRange{location:0,length},kCFStringEncodingUTF8,0,0,bytes.as_mut_ptr(),bytes.len()as isize,&mut used)};
    if converted!=length||used<=0||used as usize>bytes.len(){return Err(Error::Record);}
    let value=String::from_utf8(bytes[..used as usize].to_vec()).map_err(|_|Error::Record)?;if !text(&value){return Err(Error::Record);}Ok(value)
}
const FIELDS:[Field;5]=[Field::Name,Field::Uid,Field::Gid,Field::Guid,Field::Node];
fn key(field:Field)->CFStringRef{unsafe{match field{Field::Name=>kODAttributeTypeRecordName,Field::Uid=>kODAttributeTypeUniqueID,Field::Gid=>kODAttributeTypePrimaryGroupID,Field::Guid=>kODAttributeTypeGUID,Field::Node=>kODAttributeTypeMetaNodeLocation}}}
fn attributes()->Result<CFArray<CFString>,Error>{
    let mut strings=Vec::new();for field in FIELDS{let p=key(field);string(p.cast())?;strings.push(unsafe{CFString::wrap_under_get_rule(p)});}Ok(CFArray::from_CFTypes(&strings))
}
fn decode(record:Ref,attrs:Ref)->Result<Record,Error>{
    if record.is_null()||unsafe{CFGetTypeID(record)}!=unsafe{ODRecordGetTypeID()}||string(unsafe{ODRecordGetRecordType(record)}.cast())?!=string(unsafe{kODRecordTypeUsers}.cast())?{return Err(Error::Record);}
    let name=string(unsafe{ODRecordGetRecordName(record)}.cast())?;
    let mut error=std::ptr::null();let raw=unsafe{ODRecordCopyDetails(record,attrs,&mut error)};let details=owned(raw,error,unsafe{CFDictionaryGetTypeID()})?;
    if unsafe{CFDictionaryGetCount(details.0.cast())}!=FIELDS.len()as isize{return Err(Error::Record);}
    let mut fields=BTreeMap::new();for field in FIELDS{
        let value=unsafe{CFDictionaryGetValue(details.0.cast(),key(field).cast())};if value.is_null()||unsafe{CFGetTypeID(value)}!=unsafe{CFArrayGetTypeID()}{return Err(Error::Record);}
        let count=unsafe{CFArrayGetCount(value.cast())};let limit=if field==Field::Name{MAX_ALIASES}else{1};if count<=0||count as usize>limit{return Err(Error::Record);}
        let mut strings=Vec::new();for i in 0..count{strings.push(string(unsafe{CFArrayGetValueAtIndex(value.cast(),i)})?);}fields.insert(field,strings);
    }Ok(Record{name,fields})
}
fn query(node:&Owned,field:Field,value:&str)->Result<Record,Error>{
    let attrs=attributes()?;let value=CFString::new(value);let mut error=std::ptr::null();
    let raw=unsafe{ODQueryCreateWithNode(std::ptr::null(),node.0,kODRecordTypeUsers.cast(),key(field),0x2001,value.as_CFTypeRef(),attrs.as_CFTypeRef(),2,&mut error)};
    let query=owned(raw,error,unsafe{ODQueryGetTypeID()})?;let mut error=std::ptr::null();let raw=unsafe{ODQueryCopyResults(query.0,false,&mut error)};let rows=owned(raw,error,unsafe{CFArrayGetTypeID()})?;
    if unsafe{CFArrayGetCount(rows.0.cast())}!=1{return Err(Error::Record);}decode(unsafe{CFArrayGetValueAtIndex(rows.0.cast(),0)},attrs.as_CFTypeRef())
}
#[derive(PartialEq,Eq)]
struct Nss{uid:u32,gid:u32,name:String}
fn nss(uid:u32)->Result<Nss,Error>{
    let mut row=unsafe{std::mem::zeroed::<libc::passwd>()};let mut result=std::ptr::null_mut();let mut buffer=[0u8;16384];
    if unsafe{libc::getpwuid_r(uid,&mut row,buffer.as_mut_ptr().cast(),buffer.len(),&mut result)}!=0||result.is_null()||!std::ptr::eq(result,&row)||row.pw_uid!=uid||!id(row.pw_gid){return Err(Error::Identity);}
    let start=buffer.as_ptr()as usize;let address=row.pw_name as usize;if address<start||address>=start+buffer.len(){return Err(Error::Identity);}
    let tail=&buffer[address-start..];let length=tail.iter().position(|b|*b==0).filter(|n|*n>0&&*n<=MAX_TEXT).ok_or(Error::Identity)?;
    let name=std::str::from_utf8(&tail[..length]).map_err(|_|Error::Identity)?;if !text(name){return Err(Error::Identity);}Ok(Nss{uid,gid:row.pw_gid,name:name.into()})
}
pub(super) fn observe(uid:u32)->Result<Identity,Error>{
    let real=unsafe{libc::getuid()};let effective=unsafe{libc::geteuid()};if !id(uid)||real!=effective||effective!=0&&effective!=uid{return Err(Error::Identity);}
    let user=nss(uid)?;let mut error=std::ptr::null();let raw=unsafe{ODSessionCreate(std::ptr::null(),std::ptr::null(),&mut error)};let session=owned(raw,error,unsafe{ODSessionGetTypeID()})?;
    let mut error=std::ptr::null();let raw=unsafe{ODNodeCreateWithNodeType(std::ptr::null(),session.0,0x2201,&mut error)};let node=owned(raw,error,unsafe{ODNodeGetTypeID()})?;let search=string(unsafe{ODNodeGetName(node.0)}.cast())?;
    let by_uid=query(&node,Field::Uid,&uid.to_string())?;let identity=validate(uid,user.gid,&user.name,&by_uid)?;
    let by_name=query(&node,Field::Name,&user.name)?;let by_guid=query(&node,Field::Guid,one(&by_uid,Field::Guid)?)?;
    if validate(uid,user.gid,&user.name,&by_name)?!=identity||validate(uid,user.gid,&user.name,&by_guid)?!=identity||nss(uid)?!=user||string(unsafe{ODNodeGetName(node.0)}.cast())?!=search{return Err(Error::Identity);}Ok(identity)
}
