//! Existing service state, separate from browser-cache persistence.
//! These handles authenticate storage/account boundaries, not executable identity.
use super::*;
use crate::windows_source::{ServiceAccess,ServiceTrust};
use std::io::Write;
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_NO_TOKEN, HANDLE},
    Security::{GetTokenInformation, IsWellKnownSid, TOKEN_QUERY, TOKEN_USER, TokenUser, WinNetworkServiceSid},
    System::Threading::{GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, OpenProcessToken, OpenThreadToken},
};

#[repr(C)]
struct Guid{a:u32,b:u16,c:u16,d:[u8;8]}
#[link(name="shell32")]
unsafe extern "system"{fn SHGetKnownFolderPath(id:*const Guid,flags:u32,token:isize,path:*mut *mut u16)->i32;}
#[link(name="ole32")]
unsafe extern "system"{
    fn CoInitializeEx(reserved:*mut c_void,flags:u32)->i32;
    fn CoUninitialize();
    fn CoTaskMemFree(pointer:*mut c_void);
}
struct Apartment(bool);
impl Apartment{
    fn initialized()->Result<Self>{
        match unsafe{CoInitializeEx(std::ptr::null_mut(),0)}{
            0|1=>Ok(Self(true)),
            // COM is already initialized on this thread with another model.
            -2147417850=>Ok(Self(false)),
            _=>Err("machine data COM context unavailable".into()),
        }
    }
}
impl Drop for Apartment{fn drop(&mut self){if self.0{unsafe{CoUninitialize();}}}}
struct FolderMemory(*mut u16);
impl Drop for FolderMemory{fn drop(&mut self){unsafe{CoTaskMemFree(self.0.cast());}}}

pub(crate) fn program_data()->Result<PathBuf>{
    let _apartment=Apartment::initialized()?;
    const ID:Guid=Guid{a:0x62ab5d82,b:0xfdc1,c:0x4dc3,d:[0xa9,0xdd,0x07,0x0d,0x1d,0x49,0x5d,0x97]};
    let mut pointer=std::ptr::null_mut();
    let code=unsafe{SHGetKnownFolderPath(&ID,0,0,&mut pointer)};
    let _memory=FolderMemory(pointer);
    if code!=0||pointer.is_null(){return Err("machine data root unavailable".into());}
    let mut len=0;
    while len<32768&&unsafe{*pointer.add(len)}!=0{len+=1;}
    if len==0||len==32768{return Err("machine data root exceeds limit".into());}
    let units=unsafe{std::slice::from_raw_parts(pointer,len)};
    crate::windows_source::DrivePath::parse(units).ok_or("machine data root is not a local path")?;
    Ok(PathBuf::from(std::ffi::OsString::from_wide(units)))
}

#[link(name="kernel32")]
unsafe extern "system"{
    fn GetFileInformationByHandle(handle:*mut c_void,information:*mut FileInformation)->i32;
    fn GetFileInformationByHandleEx(handle:*mut c_void,class:i32,information:*mut c_void,size:u32)->i32;
}
struct Token(HANDLE);
impl Drop for Token{fn drop(&mut self){unsafe{CloseHandle(self.0);}}}
fn no_impersonation()->Result<()>{
    let mut token=std::ptr::null_mut();
    if unsafe{OpenThreadToken(GetCurrentThread(),TOKEN_QUERY,1,&mut token)}!=0{
        let _token=Token(token);return Err("service storage refuses impersonation".into());
    }
    if std::io::Error::last_os_error().raw_os_error()!=Some(ERROR_NO_TOKEN as i32){return Err("thread identity unavailable".into());}
    Ok(())
}
fn service_identity()->Result<String>{
    no_impersonation()?;
    let edition=crate::extension_update::EDITION;
    crate::cache_peer::agent(unsafe{GetCurrentProcessId()},edition)?;
    let mut token=std::ptr::null_mut();
    if unsafe{OpenProcessToken(GetCurrentProcess(),TOKEN_QUERY,&mut token)}==0{return Err("service token unavailable".into());}
    let token=Token(token);
    let mut bytes=[0u64;32];
    let capacity=std::mem::size_of_val(&bytes) as u32;
    let mut size=0;
    if unsafe{GetTokenInformation(token.0,TokenUser,bytes.as_mut_ptr().cast(),capacity,&mut size)}==0
        ||size<std::mem::size_of::<TOKEN_USER>() as u32||size>capacity{return Err("service account unavailable".into());}
    let user=unsafe{&*bytes.as_ptr().cast::<TOKEN_USER>()};
    if user.User.Sid.is_null()||unsafe{IsWellKnownSid(user.User.Sid,WinNetworkServiceSid)}==0{return Err("service account is not NetworkService".into());}
    crate::cache_peer::service_sid(edition)
}
fn sid_string(sid:*mut c_void)->Result<String>{
    if sid.is_null(){return Err("service storage SID missing".into());}
    let mut text=std::ptr::null_mut();
    if unsafe{ConvertSidToStringSidW(sid,&mut text)}==0{return Err("service storage SID invalid".into());}
    let _memory=Allocation(text.cast());let mut len=0;
    while len<256&&unsafe{*text.add(len)}!=0{len+=1;}
    if len==256{return Err("service storage SID exceeds limit".into());}
    Ok(String::from_utf16(unsafe{std::slice::from_raw_parts(text,len)})?)
}
fn descriptor(owner:*mut c_void,dacl:*mut c_void,service:&str,directory:bool)->Result<()>{
    let owner=sid_string(owner)?;
    if !matches!(owner.as_str(),"S-1-5-18"|"S-1-5-32-544")&&!(owner=="S-1-5-20"&&!directory){
        return Err("service storage owner refused".into());
    }
    if dacl.is_null(){return Err("service storage DACL missing".into());}
    let acl=dacl as *const Acl;let mut access=ServiceAccess::new();
    for index in 0..unsafe{(*acl).count} as u32{
        let mut ace=std::ptr::null_mut();
        if unsafe{GetAce(acl,index,&mut ace)}==0{return Err("service storage ACL unavailable".into());}
        let header=unsafe{&*(ace as *const AceHeader)};
        if header.flags&8!=0||matches!(header.kind,1|10){continue;}
        if !matches!(header.kind,0|9)||header.size<12{return Err("service storage ACE refused".into());}
        let mask=unsafe{std::ptr::read_unaligned((ace as *const u8).add(4).cast::<u32>())};
        let sid=sid_string(unsafe{(ace as *mut u8).add(8).cast()})?;
        let trust=if matches!(sid.as_str(),"S-1-5-18"|"S-1-5-32-544"){ServiceTrust::Administrator}
            else if sid==service{ServiceTrust::Service}else if sid=="S-1-3-4"{ServiceTrust::OwnerRights}else{ServiceTrust::Other};
        if !access.permits(header.kind,header.flags,mask,trust){return Err("service storage permits another principal".into());}
    }
    if !access.complete(){return Err("service storage owner rights are not restricted".into());}
    Ok(())
}
fn security(file:&File,service:&str,directory:bool)->Result<()>{
    let(mut owner,mut dacl,mut pointer)=(std::ptr::null_mut(),std::ptr::null_mut(),std::ptr::null_mut());
    let code=unsafe{GetSecurityInfo(file.as_raw_handle() as isize,1,5,&mut owner,std::ptr::null_mut(),&mut dacl,std::ptr::null_mut(),&mut pointer)};
    let _memory=Allocation(pointer);
    if code!=0{return Err("service storage security unavailable".into());}
    descriptor(owner,dacl,service,directory)
}
#[derive(Clone,Copy,PartialEq,Eq)]
#[repr(C)]
struct FileInformation{attributes:u32,created:[u32;2],accessed:[u32;2],written:[u32;2],volume:u32,size_high:u32,size_low:u32,links:u32,index_high:u32,index_low:u32}
fn information(file:&File)->Result<FileInformation>{
    let mut value=std::mem::MaybeUninit::uninit();
    if unsafe{GetFileInformationByHandle(file.as_raw_handle(),value.as_mut_ptr())}==0{return Err("service storage file identity unavailable".into());}
    Ok(unsafe{value.assume_init()})
}
/// The full 128-bit file ID is required on ReFS. Access time is deliberately
/// excluded: observing an input must not invalidate it merely by reading it.
pub(crate) fn root_document_stamp(file:&File)->Result<[u64;8]>{
    #[repr(C)]struct FileId{volume:u64,id:[u8;16]}
    let info=information(file)?;
    if info.attributes&(0x10|0x400)!=0||info.links!=1{return Err("installed document kind or links refused".into());}
    let mut id=std::mem::MaybeUninit::<FileId>::uninit();
    if unsafe{GetFileInformationByHandleEx(file.as_raw_handle(),18,id.as_mut_ptr().cast(),std::mem::size_of::<FileId>()as u32)}==0{
        return Err("installed document 128-bit identity unavailable".into());
    }
    let id=unsafe{id.assume_init()};let time=|v:[u32;2]|((v[1]as u64)<<32)|v[0]as u64;
    Ok([id.volume,u64::from_ne_bytes(id.id[..8].try_into()?),u64::from_ne_bytes(id.id[8..].try_into()?),time(info.created),time(info.written),
        ((info.size_high as u64)<<32)|info.size_low as u64,info.attributes as u64,info.links as u64])
}
fn regular(file:&File,service:&str,limit:usize)->Result<FileInformation>{
    let info=information(file)?;
    if info.attributes&(0x400|0x10)!=0||info.links!=1||size(&info)>limit as u64{return Err("service storage file refused".into());}
    security(file,service,false)?;Ok(info)
}
fn size(info:&FileInformation)->u64{((info.size_high as u64)<<32)|info.size_low as u64}
fn unchanged(a:FileInformation,b:FileInformation)->bool{
    // Read access itself may update atime, which is not a content mutation.
    a.attributes==b.attributes&&a.created==b.created&&a.written==b.written&&a.volume==b.volume
        &&a.size_high==b.size_high&&a.size_low==b.size_low&&a.links==b.links&&a.index_high==b.index_high&&a.index_low==b.index_low
}

#[link(name="ntdll")]
unsafe extern "system"{fn NtSetInformationFile(file:*mut c_void,status:*mut IoStatus,information:*const c_void,length:u32,kind:u32)->i32;}
#[repr(C)]struct Rename{replace:u8,root:*mut c_void,length:u32,name:[u16;1]}
fn set_information(file:&File,information:*const c_void,length:usize,kind:u32)->Result<()>{
    let mut status=IoStatus{status:0,information:0};
    let code=unsafe{NtSetInformationFile(file.as_raw_handle(),&mut status,information,length.try_into()?,kind)};
    if code!=0{return Err(std::io::Error::from_raw_os_error(unsafe{RtlNtStatusToDosError(code)} as i32).into());}Ok(())
}
fn rename_buffer(parent:*mut c_void,name:&str)->Result<(Vec<usize>,usize)>{
    let name:Vec<u16>=name.encode_utf16().collect();
    if !crate::windows_source::component(&name){return Err("invalid service storage filename".into());}
    let length=std::mem::size_of::<Rename>()+name.len()*2;
    let mut buffer=vec![0usize;length.div_ceil(std::mem::size_of::<usize>())];
    let header=buffer.as_mut_ptr().cast::<Rename>();
    unsafe{
        std::ptr::addr_of_mut!((*header).replace).write(1);
        std::ptr::addr_of_mut!((*header).root).write(parent);
        std::ptr::addr_of_mut!((*header).length).write((name.len()*2).try_into()?);
        std::ptr::copy_nonoverlapping(name.as_ptr(),std::ptr::addr_of_mut!((*header).name).cast::<u16>(),name.len());
    }
    Ok((buffer,length))
}
fn rename(file:&File,parent:&File,name:&str)->Result<()>{
    let(buffer,length)=rename_buffer(parent.as_raw_handle(),name)?;
    set_information(file,buffer.as_ptr().cast(),length,10)
}
fn open_child(parent:&File,name:&str,access:u32,share:u32,create:bool,security:*mut c_void)->Result<File>{
    let mut units:Vec<u16>=name.encode_utf16().collect();
    if !crate::windows_source::component(&units){return Err("invalid service storage filename".into());}
    let length=(units.len()*2).try_into()?;
    let mut name=UnicodeName{length,capacity:length,buffer:units.as_mut_ptr()};
    let mut attributes=ObjectAttributes{length:std::mem::size_of::<ObjectAttributes>() as u32,root:parent.as_raw_handle(),name:&mut name,attributes:0x40,security,quality:std::ptr::null_mut()};
    let mut status=IoStatus{status:0,information:0};let mut handle=std::ptr::null_mut();
    let code=unsafe{NtCreateFile(&mut handle,access,&mut attributes,&mut status,std::ptr::null(),0,share,if create{2}else{1},0x00200062,std::ptr::null(),0)};
    let valid=!handle.is_null()&&handle as isize!=-1;
    if code!=0||!valid{
        if valid{drop(unsafe{File::from_raw_handle(handle)});}
        return Err(std::io::Error::from_raw_os_error(if code==0{6}else{(unsafe{RtlNtStatusToDosError(code)}) as i32}).into());
    }
    Ok(unsafe{File::from_raw_handle(handle)})
}

pub(crate) struct ServiceStateDirectory{directory:File,ancestors:Vec<File>,service:String}
impl ServiceStateDirectory{
    pub(crate) fn service_sid(&self)->&str{&self.service}
    pub(crate) fn installed()->Result<Self>{
        let service=service_identity()?;
        let folder=match crate::extension_update::EDITION{"community"=>"Browser","commercial"=>"Commercial",_=>return Err("unknown service edition".into())};
        let path=program_data()?.join("Milvago").join(folder).join("state");
        Self::open(&path,service)
    }
    fn open(path:&Path,service:String)->Result<Self>{
        let route=crate::windows_source::DrivePath::parse(&path.as_os_str().encode_wide().collect::<Vec<_>>()).ok_or("invalid service state path")?;
        let root=String::from_utf16(&[route.drive,58,92])?;
        if unsafe{GetDriveTypeW(wide(&root).as_ptr())}!=3{return Err("service storage requires a fixed volume".into());}
        let root=OpenOptions::new().access_mode(0x1200a0).share_mode(3).custom_flags(0x02200000).open(root)?;
        let mut ancestors=vec![root];
        for name in route.names{
            let parent=ancestors.last().ok_or("service state ancestor missing")?;
            verify_security_mode(parent.as_raw_handle() as isize,1,Access::Ancestor,true)?;
            ancestors.push(relative(parent,&std::ffi::OsString::from_wide(&name),true)?);
        }
        let directory=ancestors.pop().ok_or("service state directory missing")?;
        // Resolve the held object's real volume too; a mutable drive alias is
        // never a substitute for retaining all directory handles.
        volume_path(&directory)?;
        let value=Self{directory,ancestors,service};value.current()?;Ok(value)
    }
    fn current(&self)->Result<()>{
        no_impersonation()?;
        for ancestor in &self.ancestors{
            let info=information(ancestor)?;
            if info.attributes&0x400!=0||info.attributes&0x10==0{return Err("service storage ancestor changed".into());}
            verify_security_mode(ancestor.as_raw_handle() as isize,1,Access::Ancestor,true)?;
        }
        let info=information(&self.directory)?;
        if info.attributes&0x400!=0||info.attributes&0x10==0{return Err("service storage directory changed".into());}
        security(&self.directory,&self.service,true)
    }
    pub(crate) fn lock(&self,exclusive:bool)->Result<File>{
        self.current()?;
        let file=open_child(&self.directory,"state.lock",0xC0120000,3,false,std::ptr::null_mut())?;
        if size(&regular(&file,&self.service,0)?)!=0{return Err("service storage lock is not empty".into());}
        if exclusive{fs2::FileExt::try_lock_exclusive(&file)?;}else{fs2::FileExt::try_lock_shared(&file)?;}
        self.current()?;regular(&file,&self.service,0)?;Ok(file)
    }
    pub(crate) fn read(&self,name:&str,limit:usize)->Result<Vec<u8>>{
        if !matches!(name,"state.key"|"state.bin")||limit==0||limit>crate::STATE_LIMIT{return Err("invalid service storage read".into());}
        self.current()?;
        let mut file=open_child(&self.directory,name,0x80120000,1,false,std::ptr::null_mut())?;
        let before=regular(&file,&self.service,limit)?;
        let mut bytes=Vec::new();(&mut file).take(limit as u64+1).read_to_end(&mut bytes)?;
        if bytes.len() as u64!=size(&before)||!unchanged(before,regular(&file,&self.service,limit)?){return Err("service storage changed during read".into());}
        self.current()?;Ok(bytes)
    }
    pub(crate) fn sync(&self)->Result<()>{
        self.current()?;
        let file=open_child(&self.directory,"state.bin",0xC0120000,1,false,std::ptr::null_mut())?;
        let before=regular(&file,&self.service,crate::STATE_LIMIT)?;file.sync_all()?;
        if !unchanged(before,regular(&file,&self.service,crate::STATE_LIMIT)?){return Err("service storage changed during flush".into());}
        self.current()
    }
    pub(crate) fn replace(&self,bytes:&[u8])->Result<()>{
        if bytes.len()>crate::STATE_LIMIT{return Err("service storage exceeds limit".into());}
        self.current()?;self.read("state.bin",crate::STATE_LIMIT)?;
        // At most one interrupted temporary occupies this reserved namespace.
        // Recovery opens that name again, never an uncertain old rename handle.
        const NAME:&str=".proxy-state.tmp";
        match open_child(&self.directory,NAME,0xC0130000,3,false,std::ptr::null_mut()){
            Ok(temporary)=>{
                regular(&temporary,&self.service,crate::STATE_LIMIT)?;self.current()?;
                let delete=1u8;set_information(&temporary,(&delete as *const u8).cast(),1,13)?;
            },
            Err(error) if error.downcast_ref::<std::io::Error>().is_some_and(|e|e.raw_os_error()==Some(2))=>{},
            Err(error)=>return Err(error),
        }
        // Explicit protected ACL, checked before any ciphertext is written.
        let text=wide(&format!("D:P(A;;FA;;;BA)(A;;FA;;;SY)(A;;FA;;;{})(A;;RC;;;OW)",self.service));
        let mut descriptor=std::ptr::null_mut();
        if unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(),1,&mut descriptor,std::ptr::null_mut())}==0{return Err("service temporary ACL unavailable".into());}
        let _descriptor=Allocation(descriptor);
        let mut file=open_child(&self.directory,NAME,0xC0130000,3,true,descriptor)?;
        let prepared=(||->Result<()>{
            regular(&file,&self.service,0)?;file.write_all(bytes)?;file.sync_all()?;
            regular(&file,&self.service,crate::STATE_LIMIT)?;self.current()?;
            Ok(())
        })();
        let result=crate::windows_source::commit_prepared(prepared,|()|rename(&file,&self.directory,"state.bin"),||{
            let delete=1u8;let _=set_information(&file,(&delete as *const u8).cast(),1,13);
        });
        drop(file);result?;
        if self.read("state.bin",crate::STATE_LIMIT)?!=bytes{return Err("service storage replacement verification failed".into());}
        Ok(())
    }
}

#[cfg(test)]mod tests{
    use super::*;
    #[test]fn windows_source_service_native_acl_checks_owner_rights_and_service_identity(){
        #[link(name="advapi32")]unsafe extern "system"{
            fn GetSecurityDescriptorOwner(value:*mut c_void,owner:*mut *mut c_void,defaulted:*mut i32)->i32;
            fn GetSecurityDescriptorDacl(value:*mut c_void,present:*mut i32,dacl:*mut *mut c_void,defaulted:*mut i32)->i32;
        }
        let service="S-1-5-80-1-2-3-4-5";
        for (text,ok) in [
            (format!("O:NSD:P(A;;FA;;;SY)(A;;FA;;;{service})(A;;RC;;;OW)"),true),
            (format!("O:NSD:P(A;;FA;;;SY)(A;;FA;;;{service})"),false),
            (format!("O:NSD:P(A;;FA;;;SY)(A;;FA;;;NS)(A;;RC;;;OW)"),false),
            (format!("O:NSD:P(A;;FA;;;SY)(A;;FA;;;{service})(A;;WD;;;OW)"),false),
            (format!("O:BUD:P(A;;FA;;;{service})(A;;RC;;;OW)"),false),
        ]{
            let mut value=std::ptr::null_mut();let text=wide(&text);
            assert_ne!(unsafe{ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(),1,&mut value,std::ptr::null_mut())},0);
            let _memory=Allocation(value);let(mut owner,mut dacl,mut present,mut defaulted)=(std::ptr::null_mut(),std::ptr::null_mut(),0,0);
            assert_ne!(unsafe{GetSecurityDescriptorOwner(value,&mut owner,&mut defaulted)},0);
            assert_ne!(unsafe{GetSecurityDescriptorDacl(value,&mut present,&mut dacl,&mut defaulted)},0);
            assert_eq!(descriptor(owner,dacl,service,false).is_ok(),ok);
        }
    }
    #[test]fn windows_source_service_native_ffi_layout_matches_supported_64_bit_abi(){
        assert_eq!(std::mem::size_of::<Guid>(),16);assert_eq!(std::mem::size_of::<FileInformation>(),52);
        assert_eq!(std::mem::offset_of!(Rename,root),8);assert_eq!(std::mem::offset_of!(Rename,name),20);
    }
    #[test]fn windows_source_service_native_rename_buffer_preserves_relative_parent_and_name(){
        let parent=0x1234usize as *mut c_void;let(buffer,length)=rename_buffer(parent,"state.bin").unwrap();
        assert!(length>=std::mem::size_of::<Rename>()+18);
        let value=unsafe{&*(buffer.as_ptr().cast::<Rename>())};
        assert_eq!(value.replace,1);assert_eq!(value.root,parent);assert_eq!(value.length,18);
        let name=unsafe{std::slice::from_raw_parts(std::ptr::addr_of!(value.name).cast::<u16>(),9)};
        assert_eq!(String::from_utf16(name).unwrap(),"state.bin");
        for name in ["","..","state.bin:stream","other\\state.bin"]{assert!(rename_buffer(parent,name).is_err());}
    }
    #[test]fn windows_source_service_native_program_data_ignores_process_environment(){
        let expected=program_data().unwrap();
        if std::env::var_os("MILVAGO_KNOWN_FOLDER_CHILD").is_some(){
            assert_ne!(expected,PathBuf::from(std::env::var_os("ProgramData").unwrap()));
            assert_eq!(root("community").unwrap(),expected.join("MilvagoAuthorization").join("community"));return;
        }
        let status=std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact","cache_windows::service_state::tests::windows_source_service_native_program_data_ignores_process_environment"])
            .env("MILVAGO_KNOWN_FOLDER_CHILD","1").env("ProgramData",r"C:\Untrusted-Process-Root").status().unwrap();
        assert!(status.success());
    }
    #[test]fn windows_source_service_native_folder_call_preserves_existing_com_apartment(){
        std::thread::spawn(||{
            assert_eq!(unsafe{CoInitializeEx(std::ptr::null_mut(),2)},0);
            let _original=Apartment(true);
            program_data().unwrap();program_data().unwrap();
            assert_eq!(unsafe{CoInitializeEx(std::ptr::null_mut(),0)},-2147417850);
        }).join().unwrap();
    }
    #[test]fn windows_source_service_native_folder_call_balances_new_com_apartment(){
        std::thread::spawn(||{
            program_data().unwrap();
            assert_eq!(unsafe{CoInitializeEx(std::ptr::null_mut(),2)},0);
            let _original=Apartment(true);
        }).join().unwrap();
    }
}
