//! Windows-only protected persistence for browser authorization.
use crate::Result;
use std::{ffi::c_void, fs::{self, File, OpenOptions}, io::Read, path::{Path, PathBuf}};
use std::os::windows::{fs::{OpenOptionsExt, MetadataExt}, io::AsRawHandle};
use std::os::windows::{ffi::{OsStrExt,OsStringExt},io::FromRawHandle};
use crate::windows_source::Access;
#[cfg_attr(not(feature = "portable-proxy"), allow(dead_code))]
#[path="windows_state.rs"]
pub(crate) mod service_state;
#[repr(C)] struct AceHeader { kind:u8, flags:u8, size:u16 }
#[repr(C)] struct Acl { revision:u8, reserved:u8, size:u16, count:u16, reserved2:u16 }
#[link(name="advapi32")]
unsafe extern "system" {
    fn GetSecurityInfo(handle:isize,kind:i32,information:u32,owner:*mut *mut c_void,group:*mut *mut c_void,dacl:*mut *mut c_void,sacl:*mut *mut c_void,descriptor:*mut *mut c_void)->u32;
    fn ConvertSidToStringSidW(sid:*mut c_void,out:*mut *mut u16)->i32;
    fn GetAce(acl:*const Acl,index:u32,ace:*mut *mut c_void)->i32;
    fn RegOpenKeyExW(key:isize,sub:*const u16,options:u32,access:u32,out:*mut isize)->i32;
    fn RegCreateKeyExW(key:isize,sub:*const u16,reserved:u32,class:*const u16,options:u32,access:u32,security:*const c_void,out:*mut isize,disposition:*mut u32)->i32;
    fn RegQueryValueExW(key:isize,name:*const u16,reserved:*mut u32,kind:*mut u32,data:*mut u8,len:*mut u32)->i32;
    fn RegSetValueExW(key:isize,name:*const u16,reserved:u32,kind:u32,data:*const u8,len:u32)->i32;
    fn RegCloseKey(key:isize)->i32;
    fn ConvertStringSecurityDescriptorToSecurityDescriptorW(text:*const u16,revision:u32,out:*mut *mut c_void,size:*mut u32)->i32;
}
#[link(name="kernel32")]
unsafe extern "system" {
    fn LocalFree(memory:*mut c_void)->*mut c_void; fn GetTickCount64()->u64; fn GetDriveTypeW(root:*const u16)->u32;
    fn GetFinalPathNameByHandleW(file:*mut c_void,path:*mut u16,capacity:u32,flags:u32)->u32;
}
#[repr(C)]
struct UnicodeName{length:u16,capacity:u16,buffer:*mut u16}
#[repr(C)]
struct ObjectAttributes{length:u32,root:*mut c_void,name:*mut UnicodeName,attributes:u32,security:*mut c_void,quality:*mut c_void}
#[repr(C)]
struct IoStatus{status:usize,information:usize}
#[link(name="ntdll")]
unsafe extern "system" {
    fn NtCreateFile(file:*mut *mut c_void,access:u32,attributes:*mut ObjectAttributes,status:*mut IoStatus,allocation:*const i64,
        file_attributes:u32,sharing:u32,disposition:u32,options:u32,extended:*const c_void,extended_len:u32)->i32;
    fn RtlNtStatusToDosError(status:i32)->u32;
}
fn relative(parent:&File,name:&std::ffi::OsStr,directory:bool)->Result<File>{
    let mut units:Vec<u16>=name.encode_wide().collect();
    if !crate::windows_source::component(&units){return Err("invalid protected source component".into());}
    let length=u16::try_from(units.len().checked_mul(2).ok_or("protected source name overflow")?)?;
    let mut name=UnicodeName{length,capacity:length,buffer:units.as_mut_ptr()};
    let mut attributes=ObjectAttributes{length:std::mem::size_of::<ObjectAttributes>() as u32,root:parent.as_raw_handle(),name:&mut name,
        attributes:0x40,security:std::ptr::null_mut(),quality:std::ptr::null_mut()};
    let mut status=IoStatus{status:0,information:0};let mut handle=std::ptr::null_mut();
    // Do not combine FILE_DIRECTORY_FILE with FILE_OPEN_REPARSE_POINT: that
    // combination is not in NtCreateFile's documented directory option list.
    // Confirm the actual directory kind before using a returned handle as RootDirectory.
    let code=unsafe{NtCreateFile(&mut handle,if directory{0x1200a0}else{0x80120000},&mut attributes,&mut status,
        std::ptr::null(),0,if directory{3}else{1},1,0x00200020|if directory{0}else{0x40},std::ptr::null(),0)};
    let valid=!handle.is_null() && handle as isize != -1;
    if code!=0 || !valid {
        if valid{drop(unsafe{File::from_raw_handle(handle)});}
        return Err(std::io::Error::from_raw_os_error(if code==0{6}else{(unsafe{RtlNtStatusToDosError(code)}) as i32}).into());
    }
    let file=unsafe{File::from_raw_handle(handle)};
    let metadata=file.metadata()?;
    if metadata.file_attributes()&0x400!=0 || if directory{!metadata.is_dir()}else{!metadata.is_file()}{return Err("redirected or wrong-kind protected source".into());}
    Ok(file)
}
fn volume_path(file:&File)->Result<PathBuf>{
    let mut capacity=256;
    for _ in 0..3 {
        let mut path=vec![0u16;capacity as usize];
        let count=unsafe{GetFinalPathNameByHandleW(file.as_raw_handle(),path.as_mut_ptr(),capacity,1)};
        if count==0{return Err(std::io::Error::last_os_error().into());}
        if count>=capacity {
            if count>32768{return Err("protected source path exceeds limit".into());}
            capacity=count;continue;
        }
        path.truncate(count as usize);
        // A GUID path comes from this held object's volume, not a mutable DOS
        // drive mapping. SMB shares do not provide volume GUID paths here.
        let root=crate::windows_source::volume_root(&path).ok_or("protected source volume unavailable")?;
        let root:Vec<u16>=root.iter().copied().chain(Some(0)).collect();
        if unsafe{GetDriveTypeW(root.as_ptr())}!=3{return Err("protected source is not on a fixed local volume".into());}
        return Ok(PathBuf::from(std::ffi::OsString::from_wide(&path)));
    }
    Err("protected source name did not stabilize".into())
}
struct Allocation(*mut c_void);
impl Drop for Allocation { fn drop(&mut self) { unsafe{LocalFree(self.0);} } }
fn wide(text:&str)->Vec<u16>{text.encode_utf16().chain(Some(0)).collect()}
fn privileged(sid:*const c_void,installer:bool)->Result<bool>{
    if sid.is_null(){return Err("cache SID absent".into())}
    let mut text=std::ptr::null_mut();
    if unsafe{ConvertSidToStringSidW(sid.cast_mut(),&mut text)}==0{return Err("cache SID unavailable".into())}
    let _memory=Allocation(text.cast());let mut len=0;
    while unsafe{*text.add(len)}!=0{len+=1;}
    let sid=String::from_utf16(unsafe{std::slice::from_raw_parts(text,len)})?;
    Ok(matches!(sid.as_str(),"S-1-5-18"|"S-1-5-32-544") || (installer && sid=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"))
}
fn verify(file:&File,private:bool,installer:bool)->Result<()>{
    if file.metadata()?.file_attributes()&0x400!=0{return Err("redirected cache path".into())}
    verify_security(file.as_raw_handle() as isize,1,private,installer)
}
fn verify_security(handle:isize,kind:i32,private:bool,installer:bool)->Result<()>{
    verify_security_mode(handle,kind,if private{Access::Private}else{Access::Public},installer)
}
fn verify_security_mode(handle:isize,kind:i32,access:Access,installer:bool)->Result<()>{
    let(mut owner,mut dacl,mut descriptor)=(std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut());
    let status=unsafe{GetSecurityInfo(handle,kind,5,&mut owner,std::ptr::null_mut(),&mut dacl,std::ptr::null_mut(),&mut descriptor)};
    let _memory=Allocation(descriptor);
    if status!=0{return Err("cache ownership or ACL rejected".into())}
    verify_descriptor_mode(owner,dacl,access,installer)
}
#[cfg(test)]
fn verify_descriptor(owner:*mut c_void,dacl:*mut c_void,private:bool,installer:bool)->Result<()>{
    verify_descriptor_mode(owner,dacl,if private{Access::Private}else{Access::Public},installer)
}
fn verify_descriptor_mode(owner:*mut c_void,dacl:*mut c_void,access:Access,installer:bool)->Result<()>{
    if dacl.is_null()||!privileged(owner,installer)?{return Err("cache ownership or ACL rejected".into())}
    let acl=dacl as *const Acl;
    for index in 0..unsafe{(*acl).count} as u32{
        let mut ace=std::ptr::null_mut();
        if unsafe{GetAce(acl,index,&mut ace)}==0{return Err("cache ACL unavailable".into())}
        let header=unsafe{&*(ace as *const AceHeader)};
        // 1 and 10 are denials (plain and conditional): they only take access away.
        if matches!(header.kind,1|10)||header.flags&8!=0{continue}
        // 9 is a conditional grant, laid out like a plain one (mask, then SID). Edge puts one on
        // its installed msedge.exe (measured 2026-10-15): refusing it rejected every Edge
        // native-messaging session. The condition is ignored, as if the grant always applied.
        if !matches!(header.kind,0|9)||header.size<12{return Err("unsupported cache ACL".into())}
        let mask=unsafe{*((ace as *const u8).add(4) as *const u32)};
        if !access.permits(header.kind,header.flags,mask,privileged(unsafe{(ace as *const u8).add(8).cast()},installer)?){return Err("cache ACL permits untrusted access".into())}
    }
    Ok(())
}
pub struct Directory { path:PathBuf, _handle:File, _ancestors:Vec<File>, private:bool, installer:bool }
fn legacy_snapshot(name:&str)->bool {
    name.strip_prefix("state.").and_then(|n|n.strip_suffix(".tmp"))
        .is_some_and(|id|uuid::Uuid::parse_str(id).is_ok_and(|value|value.to_string()==id))
}
impl Directory {
    pub(crate) fn verify_root_document(&self,file:&File)->Result<()>{
        if self.private||self.installer{return Err("installed authority requires its strict public root".into());}
        for ancestor in &self._ancestors{
            verify_security_mode(ancestor.as_raw_handle()as isize,1,Access::Ancestor,true)?;
        }
        verify(&self._handle,false,false)?;verify(file,false,false)
    }
    pub fn open(path:&Path,private:bool)->Result<Self>{Self::open_mode(path,private,false)}
    /// Only fixed installed browser/runtime/MSI paths may trust Windows servicing.
    /// Authorization keys and journals deliberately never use this exception.
    pub fn installed(path:&Path)->Result<Self>{Self::open_mode(path,false,true)}
    fn open_mode(path:&Path,private:bool,installer:bool)->Result<Self>{
        let route=crate::windows_source::DrivePath::parse(&path.as_os_str().encode_wide().collect::<Vec<_>>()).ok_or("cache requires a bounded local absolute path")?;
        let root=String::from_utf16(&[route.drive,58,92])?;
        if unsafe{GetDriveTypeW(wide(&root).as_ptr())}!=3{return Err("cache requires a fixed local volume".into());}
        let root=OpenOptions::new().access_mode(0x20080).share_mode(3).custom_flags(0x02000000|0x00200000).open(root)?;
        if !root.metadata()?.is_dir() || root.metadata()?.file_attributes()&0x400!=0{return Err("cache volume directory refused".into());}
        let mut chain=vec![root];
        for name in route.names {
            // Windows servicing may own OS ancestors, never an authorization leaf.
            verify_security_mode(chain.last().ok_or("cache source absent")?.as_raw_handle() as isize,1,Access::Ancestor,true)?;
            let child=relative(chain.last().ok_or("cache source absent")?,&std::ffi::OsString::from_wide(&name),true)?;
            chain.push(child);
        }
        let handle=chain.pop().ok_or("cache source absent")?;verify(&handle,private,installer)?;
        let path=volume_path(&handle)?;
        Ok(Self{path,_handle:handle,_ancestors:chain,private,installer})
    }
    pub fn hold_file(&self,name:&std::ffi::OsStr)->Result<File>{
        let file=relative(&self._handle,name,false)?;
        verify(&file,self.private,self.installer)?;if !file.metadata()?.is_file(){return Err("protected leaf is not a file".into())}Ok(file)
    }
    pub fn contains(&self,name:&str)->Result<bool>{Ok(self.path.join(name).try_exists()?)}
    pub fn read(&self,name:&str,limit:u64)->Result<Vec<u8>>{
        if !matches!(name,"anchor.json"|"state.bin"|"pending.bin"|"custody.json"|"release.json"|"guest-failures.json")&&!legacy_snapshot(name){return Err("invalid cache file".into())}
        let file=relative(&self._handle,std::ffi::OsStr::new(name),false)?;
        verify(&file,self.private,self.installer)?;
        if !file.metadata()?.is_file()||file.metadata()?.len()>limit{return Err("cache file exceeds limit".into())}
        let mut bytes=Vec::new();file.take(limit+1).read_to_end(&mut bytes)?;
        if bytes.len() as u64>limit{return Err("cache file exceeds limit".into())}Ok(bytes)
    }
    pub fn write(&self,name:&str,bytes:&[u8])->Result<()>{
        if !matches!(name,"anchor.json"|"state.bin"|"pending.bin"|"custody.json"|"release.json"|"guest-failures.json"){return Err("invalid cache file".into())}
        let path=self.path.join(name);
        if path.exists(){self.read(name,12 * 1024 * 1024 + crate::browser_broker::MAX_TRANSFER_FORMAT_BYTES as u64)?;}
        crate::atomic_private(&path,bytes)?;
        if self.read(name,12 * 1024 * 1024 + crate::browser_broker::MAX_TRANSFER_FORMAT_BYTES as u64)?!=bytes{return Err("cache durable readback failed".into())}Ok(())
    }
    pub(crate) fn legacy_snapshots(&self)->Result<Vec<String>>{
        if !self.private{return Err("cache recovery requires private directory".into())}
        let mut names=Vec::new();
        for entry in fs::read_dir(&self.path)? {
            let entry=entry?;let name=entry.file_name();
            if let Some(name)=name.to_str().filter(|name|legacy_snapshot(name)) {
                if names.len()>=64{return Err("too many cache recovery candidates".into())}
                names.push(name.to_owned());
            }
        }
        names.sort();Ok(names)
    }
    /// Interoperates with the MSI FileStream byte-zero lock. A transaction sets
    /// its marker before snapshots and removes it only after restoration becomes
    /// impossible; custody cannot move into a rollbackable agent state meanwhile.
    pub fn delivery_guard(&self,edition:&str)->Result<File>{
        if !self.private{return Err("delivery guard requires private directory".into())}
        let guard=OpenOptions::new().read(true).write(true).create(true).truncate(false).share_mode(3)
            .custom_flags(0x00200000).open(self.path.join("custody.lock"))?;
        verify(&guard,true,false)?;fs2::FileExt::try_lock_exclusive(&guard)?;
        if self.path.join("custody.json").try_exists()? {
            let marker:serde_json::Value=serde_json::from_slice(&self.read("custody.json",4096)?)?;
            if marker["edition"]!=edition||marker["active"]!=true{return Err("delivery barrier invalid".into())}
            return Err("MSI state may still be restored".into());
        }
        Ok(guard)
    }
    pub fn lock(&self)->Result<File>{
        let file=OpenOptions::new().read(true).write(true).create(true).truncate(false).custom_flags(0x00200000).open(self.path.join("authority.lock"))?;
        verify(&file,true,false)?;fs2::FileExt::try_lock_exclusive(&file)?;Ok(file)
    }
}
pub fn root(edition:&str)->Result<PathBuf>{
    if !matches!(edition,"community"|"commercial"){return Err("invalid cache edition".into())}
    Ok(service_state::program_data()?.join("MilvagoAuthorization").join(edition))
}
pub fn tick()->u64{unsafe{GetTickCount64()}}
struct Registry(isize);
impl Drop for Registry{fn drop(&mut self){unsafe{RegCloseKey(self.0);}}}
fn registry(edition:&str)->Result<Registry>{
    if !matches!(edition,"community"|"commercial"){return Err("invalid cache edition".into())}
    let path=wide(&format!("SOFTWARE\\MilvagoAuthorization\\{edition}"));let mut handle=0;
    let code=unsafe{RegOpenKeyExW(0x80000002u32 as i32 as isize,path.as_ptr(),0,0x20019|0x20006|0x100,&mut handle)};
    if code!=0{return Err("cache registry provisioning unavailable".into())}
    let key=Registry(handle);verify_security(handle,4,true,false)?;Ok(key)
}
/// Persistent initialization marker prevents a repair from recreating deleted
/// authority files. This registry tree is outside MSI snapshot/restore scope.
pub fn initialized(edition:&str,set:bool)->Result<bool>{
    let root=registry(edition)?;let name=wide("Initialized");let(mut len,mut kind,mut value)=(4u32,0u32,0u32);
    let code=unsafe{RegQueryValueExW(root.0,name.as_ptr(),std::ptr::null_mut(),&mut kind,(&mut value as *mut u32).cast(),&mut len)};
    if code==0{return if kind==4&&len==4&&value==1{Ok(true)}else{Err("cache initialization marker corrupt".into())}}
    if code!=2{return Err("cache initialization marker unavailable".into())}
    if set {let value=1u32;if unsafe{RegSetValueExW(root.0,name.as_ptr(),0,4,(&value as *const u32).cast(),4)}!=0{return Err("cache initialization marker write failed".into())}}
    Ok(false)
}
#[repr(C)]struct SecurityAttributes{length:u32,descriptor:*mut c_void,inherit:i32}
pub fn boot(edition:&str,create:bool)->Result<String>{
    let root=registry(edition)?;let name=wide("Boot");let mut handle=0;
    let code=unsafe{RegOpenKeyExW(root.0,name.as_ptr(),0,0x20019,&mut handle)};
    let mut created=false;
    if code==2&&create{
        let mut descriptor=std::ptr::null_mut();let acl=wide("D:P(A;;KA;;;SY)(A;;KA;;;BA)");
        if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(acl.as_ptr(),1,&mut descriptor,std::ptr::null_mut())}==0{return Err("boot ACL unavailable".into())}
        let _memory=Allocation(descriptor);let sa=SecurityAttributes{length:std::mem::size_of::<SecurityAttributes>() as u32,descriptor,inherit:0};let mut disposition=0;
        let code=unsafe{RegCreateKeyExW(root.0,name.as_ptr(),0,std::ptr::null(),1,0x20019|0x20006,(&sa as *const SecurityAttributes).cast(),&mut handle,&mut disposition)};
        if code!=0||disposition!=1{return Err("boot marker creation refused".into())}created=true;
    }else if code!=0{return Err("boot authorization absent".into())}
    let key=Registry(handle);verify_security(handle,4,true,false)?;let name=wide("Identity");
    if created{let text=wide(&uuid::Uuid::new_v4().to_string());if unsafe{RegSetValueExW(key.0,name.as_ptr(),0,1,text.as_ptr().cast(),(text.len()*2) as u32)}!=0{return Err("boot marker write failed".into())}}
    let(mut kind,mut len)=(0u32,74u32);let mut value=[0u16;37];
    if unsafe{RegQueryValueExW(key.0,name.as_ptr(),std::ptr::null_mut(),&mut kind,value.as_mut_ptr().cast(),&mut len)}!=0||kind!=1||len!=74||value[36]!=0{return Err("boot marker corrupt".into())}
    let id=String::from_utf16(&value[..36])?;uuid::Uuid::parse_str(&id)?;Ok(id)
}

#[derive(serde::Serialize,serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Epoch {
    installation:String,generation:u64,cache_hash:String,policy_revision:u64,catalog_revision:u64,
    boot:String,deadline:Option<u64>,armed:bool,last_tick:u64,queue_hash:String,
}
#[link(name="advapi32")]
unsafe extern "system" { fn RegFlushKey(key:isize)->i32; }
pub fn save_epoch(journal:&crate::browser_cache::Journal,queue_hash:String)->Result<()> {
    let epoch=Epoch{installation:journal.pin.installation.clone(),generation:journal.generation,cache_hash:journal.cache_hash.clone(),
        policy_revision:journal.policy_revision,catalog_revision:journal.catalog_revision,boot:journal.boot.clone(),deadline:journal.deadline,
        armed:journal.armed,last_tick:journal.last_tick,queue_hash};
    let bytes=serde_json::to_vec(&epoch)?;if bytes.len()>2048{return Err("authorization journal exceeds limit".into())}
    let root=registry(&journal.pin.edition)?;let name=wide("Epoch");
    if unsafe{RegSetValueExW(root.0,name.as_ptr(),0,3,bytes.as_ptr(),bytes.len() as u32)}!=0
        ||unsafe{RegFlushKey(root.0)}!=0{return Err("authorization journal persistence failed".into())}Ok(())
}
pub(crate) fn read_epoch(edition:&str)->Result<Epoch> {
    let root=registry(edition)?;let name=wide("Epoch");let mut bytes=vec![0u8;2048];let(mut kind,mut len)=(0,2048);
    if unsafe{RegQueryValueExW(root.0,name.as_ptr(),std::ptr::null_mut(),&mut kind,bytes.as_mut_ptr(),&mut len)}!=0
        ||kind!=3||len>2048{return Err("authorization journal missing or corrupt".into())}
    Ok(serde_json::from_slice(&bytes[..len as usize])?)
}
impl Epoch {
    pub(crate) fn apply(&self,journal:&mut crate::browser_cache::Journal,queue_hash:&str)->Result<()> {
    let epoch=self;
    if epoch.queue_hash!=queue_hash||epoch.installation!=journal.pin.installation||epoch.generation!=journal.generation||epoch.cache_hash!=journal.cache_hash
        ||epoch.policy_revision!=journal.policy_revision||epoch.catalog_revision!=journal.catalog_revision {
        return Err("cache no longer matches authorization journal".into());
    }
    journal.boot=epoch.boot.clone();journal.deadline=epoch.deadline;journal.armed=epoch.armed;journal.last_tick=epoch.last_tick;Ok(())
    }
}

#[cfg(test)]
mod recovery_path_tests {
    use super::legacy_snapshot;
    #[test]
    fn only_exact_legacy_snapshot_leaves_are_candidates() {
        let id=uuid::Uuid::new_v4().to_string();
        assert!(legacy_snapshot(&format!("state.{id}.tmp")));
        for name in [format!("../state.{id}.tmp"),format!("state.{id}.tmp/child"),
            format!("state.{id}.tmp:stream"),format!("state.{id}.tmp.bak"),
            format!("pending.{id}.tmp"),format!("state.{}.tmp",id.to_uppercase()),
            "state.invalid.tmp".into(),"state.bin".into()] {
            assert!(!legacy_snapshot(&name));
        }
    }
}

#[cfg(test)]
mod acl_tests {
    use super::{Allocation,ConvertStringSecurityDescriptorToSecurityDescriptorW,c_void,verify_descriptor,wide};
    #[link(name="advapi32")]
    unsafe extern "system" {
        fn GetSecurityDescriptorOwner(descriptor:*mut c_void,owner:*mut *mut c_void,defaulted:*mut i32)->i32;
        fn GetSecurityDescriptorDacl(descriptor:*mut c_void,present:*mut i32,dacl:*mut *mut c_void,defaulted:*mut i32)->i32;
    }
    fn check(sddl:&str,private:bool)->crate::Result<()> {
        let text=wide(sddl);let mut descriptor=std::ptr::null_mut();
        assert_ne!(unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(),1,&mut descriptor,std::ptr::null_mut())},0,"{sddl}");
        let _memory=Allocation(descriptor);
        let(mut owner,mut dacl,mut present,mut defaulted)=(std::ptr::null_mut(),std::ptr::null_mut(),0,0);
        assert_ne!(unsafe{GetSecurityDescriptorOwner(descriptor,&mut owner,&mut defaulted)},0);
        assert_ne!(unsafe{GetSecurityDescriptorDacl(descriptor,&mut present,&mut dacl,&mut defaulted)},0);
        verify_descriptor(owner,dacl,private,true)
    }
    const CONDITION:&str="(WIN://SYSAPPID Contains \"Example.Browser_0000000000000\")";
    #[test]
    fn installed_browser_with_a_conditional_read_grant_is_accepted() {
        // Shape of the DACL Edge puts on msedge.exe: read for users, granted conditionally.
        let edge=format!("O:SYD:AI(A;ID;FA;;;SY)(A;ID;0x1200a9;;;BU)(XA;ID;0x1200a9;;;BU;{CONDITION})(A;ID;0x1200a9;;;AC)(A;ID;FA;;;BA)");
        check(&edge,false).unwrap();
    }
    #[test]
    fn conditional_aces_never_open_a_way_in() {
        // A conditional grant is judged as if its condition always held.
        assert!(check(&format!("O:SYD:(A;;FA;;;SY)(XA;;FA;;;BU;{CONDITION})"),false).is_err());
        assert!(check(&format!("O:SYD:(A;;FA;;;SY)(XA;;0x100;;;WD;{CONDITION})"),false).is_err());
        assert!(check(&format!("O:SYD:(A;;FA;;;SY)(XA;;0x1200a9;;;BU;{CONDITION})"),true).is_err());
        // A conditional denial only removes access.
        check(&format!("O:SYD:(A;;FA;;;SY)(XD;;FA;;;BU;{CONDITION})"),false).unwrap();
        // An untrusted owner stays refused.
        assert!(check(&format!("O:BUD:(A;;FA;;;SY)(XA;;0x1200a9;;;BU;{CONDITION})"),false).is_err());
    }
}

#[cfg(test)]
mod source_tests {
    use super::*;
    fn parent(path:&Path)->File {
        OpenOptions::new().access_mode(0x120080).share_mode(7).custom_flags(0x02000000|0x00200000).open(path).unwrap()
    }
    #[test]
    fn windows_source_native_relative_read_keeps_original_directory_after_rename() {
        let temporary=tempfile::tempdir().unwrap();let original=temporary.path().join("original");let moved=temporary.path().join("moved");
        fs::create_dir(&original).unwrap();fs::write(original.join("document"),b"original").unwrap();let held=parent(&original);
        fs::rename(&original,&moved).unwrap();fs::create_dir(&original).unwrap();fs::write(original.join("document"),b"replacement").unwrap();
        let mut file=relative(&held,std::ffi::OsStr::new("document"),false).unwrap();let mut bytes=Vec::new();file.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes,b"original");
    }
    #[test]
    fn windows_source_native_relative_open_refuses_wrong_object_kind_and_name() {
        let temporary=tempfile::tempdir().unwrap();let held=parent(temporary.path());fs::write(temporary.path().join("regular"),b"data").unwrap();
        fs::create_dir(temporary.path().join("directory")).unwrap();
        assert!(relative(&held,std::ffi::OsStr::new("regular"),true).is_err());assert!(relative(&held,std::ffi::OsStr::new("directory"),false).is_err());
        for name in ["..","regular:stream","directory\\regular","regular.",""] {assert!(relative(&held,std::ffi::OsStr::new(name),false).is_err());}
    }
    #[test]
    fn windows_source_native_ffi_layout_matches_supported_64_bit_abi() {
        assert_eq!(std::mem::size_of::<usize>(),8);assert_eq!(std::mem::size_of::<UnicodeName>(),16);
        assert_eq!(std::mem::size_of::<ObjectAttributes>(),48);assert_eq!(std::mem::size_of::<IoStatus>(),16);
    }
}
