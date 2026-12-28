//! Operational incoming/installed composite handles. These are neither factory
//! captures nor authority to sign, execute, approve or install an application.
use super::*;
mod operational;
pub use operational::{ApplicationOperationalInput,BrowserRolePins,APPLICATION_EXPECTED_BYTES};
mod retirement;
pub use retirement::ApplicationRetirementRequest;

#[repr(C)]
#[derive(Clone,Debug,PartialEq,Eq)]
struct NativeInstalledApplication{roles:[NativeExpected;3],agent_pins:[[u8;20];2],cdhashes:[[u8;20];3],selected_agent:[u8;20]}
unsafe extern "C"{
    fn mlv_installed_application_expected_valid(expected:*const NativeInstalledApplication)->i32;
    fn mlv_application_delivery_node(edition:u32,index:u32,parent:*mut i32,name:*mut *const std::ffi::c_char,limit:*mut u64)->i32;
}
#[derive(Clone,Debug,PartialEq,Eq)]
pub struct ExpectedInstalledApplication{native:NativeInstalledApplication}
impl ExpectedInstalledApplication{
    /// Independent executable bytes, the selected Agent and all five pins come from the
    /// complete verified v2 release, never from the candidate application.
    #[allow(clippy::too_many_arguments)]
    pub fn new(edition:Edition,team:&str,release:&str,source:&str,architecture:Architecture,executables:[CapturedReviewPart;3],agent_pins:[[u8;20];2],cdhashes:[[u8;20];3],selected_agent:[u8;20])->Result<Self,Error>{
        let mut roles=Vec::new();
        for((binary,profile),executable)in [("milvago-safari-app",6),("milvago-safari-extension",5),("milvago-network-proxy",4)].into_iter().zip(executables){
            let mut expected=ExpectedAgent::new(edition,team,release,source,binary,false,&[architecture],executable.bytes(),&hex(executable.sha256()))?;
            expected.native.profile=profile;roles.push(expected.native);
        }
        let native=NativeInstalledApplication{roles:roles.try_into().map_err(|_|Error::Expected)?,agent_pins,cdhashes,selected_agent};
        if unsafe{mlv_installed_application_expected_valid(&native)}!=1{return Err(Error::Expected);}Ok(Self{native})
    }
    pub fn path(&self)->std::path::PathBuf{Path::new("/Applications").join(self.name())}
    pub fn replacement_staging_path(&self)->std::path::PathBuf{Path::new("/Applications").join(if self.native.roles[0].edition==0{".milvago-community-application.next"}else{".milvago-commercial-application.next"})}
    pub fn source_path(&self)->std::path::PathBuf{Path::new("/Library/Application Support/Milvago").join(if self.native.roles[0].edition==0{"community"}else{"commercial"}).join("installation/application-source").join(self.name())}
    pub fn release_path(&self,location:&ReleaseLocation)->Result<std::path::PathBuf,Error>{location.artifact_path(self.native.roles[0].edition,3)}
    pub fn executable_sizes(&self)->[u64;3]{self.native.roles.each_ref().map(|e|e.bytes)}
    pub fn executable_sha256(&self)->[[u8;32];3]{self.native.roles.each_ref().map(|e|e.sha256)}
    pub fn staging_path(&self)->std::path::PathBuf{Path::new("/Applications").join(if self.native.roles[0].edition==0{".milvago-community-application.pending"}else{".milvago-commercial-application.pending"})}
    pub fn nodes(&self)->Result<Vec<ApplicationNode>,Error>{
        let mut nodes=Vec::with_capacity(APPLICATION_NODES);let mut file=0;
        for index in 0..APPLICATION_NODES as u32{let(parent,name,maximum)=node(self.native.roles[0].edition,index)?;
            if (parent<0&&index!=0)||(parent>=0&&parent as u32>=index){return Err(Error::Expected);}
            let part=if maximum==0{None}else{let value=ApplicationFile::from_index(file)?;file+=1;Some(value)};
            nodes.push(ApplicationNode{parent:if parent<0{None}else{Some(parent as usize)},name,file:part});
        }
        if file!=APPLICATION_FILES as u32{return Err(Error::Expected);}Ok(nodes)
    }
    fn name(&self)->&'static str{if self.native.roles[0].edition==0{"Milvago Community.app"}else{"Milvago Enterprise.app"}}
}

/// Nodes and files of the delivered application, with its stapled ticket.
pub const APPLICATION_NODES:usize=50+crate::SAFARI_RESOURCE_COUNT;
pub const APPLICATION_FILES:usize=25+crate::SAFARI_RESOURCE_COUNT;
/// File indices of the Safari resources, then of the app, Safari and provider executables.
pub const APPLICATION_RESOURCES:std::ops::Range<usize>=14..14+crate::SAFARI_RESOURCE_COUNT;
pub const APPLICATION_EXECUTABLES:[usize;3]=[1,13,16+crate::SAFARI_RESOURCE_COUNT];

/// Closed layout information, not an observation or a caller-supplied recipe.
pub struct ApplicationNode{parent:Option<usize>,name:String,file:Option<ApplicationFile>}
impl ApplicationNode{
    pub fn parent(&self)->Option<usize>{self.parent}
    pub fn name(&self)->&str{&self.name}
    pub fn file(&self)->Option<ApplicationFile>{self.file}
    pub fn installed_mode(&self)->u32{self.file.map_or(0o755,ApplicationFile::installed_mode)}
}

/// Closed file identifiers in the fixed composite layout, never caller paths.
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct ApplicationFile(u32);
impl ApplicationFile{
    pub const ALL:[Self;APPLICATION_FILES]={let mut all=[Self(0);APPLICATION_FILES];let mut i=0;while i<APPLICATION_FILES{all[i]=Self(i as u32);i+=1;}all};
    pub fn from_index(index:u32)->Result<Self,Error>{if index<APPLICATION_FILES as u32{Ok(Self(index))}else{Err(Error::Expected)}}
    pub fn index(self)->usize{self.0 as usize}
    pub fn relative_path(self,edition:Edition)->Result<std::path::PathBuf,Error>{
        let edition=if edition==Edition::Community{0}else{1};let mut index=file_node(self)?.0;let mut names=Vec::new();
        loop{let(parent,name,_)=node(edition,index)?;names.push(name);if parent<0{break;}if parent as u32>=index{return Err(Error::Expected);}index=parent as u32;}
        Ok(names.into_iter().rev().collect())
    }
    pub fn installed_mode(self)->u32{if APPLICATION_EXECUTABLES.contains(&self.index()){0o755}else{0o644}}
    pub fn maximum_bytes(self)->Result<u64,Error>{Ok(file_node(self)?.1)}
}
fn node(edition:u32,index:u32)->Result<(i32,String,u64),Error>{
    let mut parent=0;let mut name=std::ptr::null();let mut limit=0;
    if unsafe{mlv_application_delivery_node(edition,index,&mut parent,&mut name,&mut limit)}!=1||name.is_null(){return Err(Error::Expected);}
    // The C layout returns only pointers to static, terminated name constants.
    let name=unsafe{std::ffi::CStr::from_ptr(name)}.to_str().map_err(|_|Error::Expected)?.to_owned();
    if name.is_empty()||name.contains('/')||matches!(name.as_str(),"."|".."){return Err(Error::Expected);}Ok((parent,name,limit))
}
fn file_node(file:ApplicationFile)->Result<(u32,u64),Error>{
    let mut found=0;for index in 0..APPLICATION_NODES as u32{let(_,_,limit)=node(0,index)?;if limit!=0{if found==file.0{return Ok((index,limit));}found+=1;}}
    Err(Error::Expected)
}
fn admit_application(expected:&ExpectedInstalledApplication,facts:[NativeObservation;3])->Result<(),Error>{
    for(i,(e,f))in expected.native.roles.iter().zip(facts).enumerate(){
        if f.bytes!=e.bytes||f.sha256!=e.sha256||f.count!=1{return Err(Error::Snapshot);}
        let slice=f.slices[0];if slice.cpu!=e.cpus[0]{return Err(Error::Architecture);}
        if !matches!(slice.algorithm,2|4)||slice.flags&0x12000!=0x12000||slice.flags&2!=0||slice.cdhash!=expected.native.cdhashes[i]{return Err(Error::Signature);}
    }Ok(())
}
#[repr(C)]
#[derive(Default)]
pub struct ApplicationSourcePart{bytes:u64,sha256:[u8;32]}
impl ApplicationSourcePart{pub fn bytes(&self)->u64{self.bytes}pub fn sha256(&self)->&[u8;32]{&self.sha256}}
fn admit_parts(expected:&ExpectedInstalledApplication,parts:&[ApplicationSourcePart;APPLICATION_FILES])->Result<(),Error>{
    let mut total=0u64;let mut resources=0u64;
    for(file,part)in ApplicationFile::ALL.into_iter().zip(parts){
        if part.bytes==0||part.bytes>file_node(file)?.1||part.sha256==[0;32]{return Err(Error::Snapshot);}
        total=total.checked_add(part.bytes).ok_or(Error::Snapshot)?;
        if APPLICATION_RESOURCES.contains(&file.index()){resources+=part.bytes;}
    }
    if total>LIMIT||resources>16*1024*1024{return Err(Error::Snapshot);}
    for(i,index)in APPLICATION_EXECUTABLES.into_iter().enumerate(){if parts[index].bytes!=expected.native.roles[i].bytes||parts[index].sha256!=expected.native.roles[i].sha256{return Err(Error::Snapshot);}}
    Ok(())
}
struct Delivery{
    expected:ExpectedInstalledApplication,
    #[cfg(target_os="macos")]handle:Option<std::ptr::NonNull<std::ffi::c_void>>,
}
#[cfg(target_os="macos")]
unsafe extern "C"{
    fn mlv_identity_application_source_open(expected:*const NativeInstalledApplication,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation,parts:*mut ApplicationSourcePart)->i32;
    fn mlv_identity_application_installed_open(expected:*const NativeInstalledApplication,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation)->i32;
    fn mlv_identity_application_staged_open(expected:*const NativeInstalledApplication,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation)->i32;
    fn mlv_identity_application_replacement_open(expected:*const NativeInstalledApplication,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation)->i32;
    fn mlv_identity_application_delivery_check(handle:*mut std::ffi::c_void)->i32;
    fn mlv_identity_application_delivery_revalidate(handle:*mut std::ffi::c_void,output:*mut NativeObservation)->i32;
    fn mlv_identity_application_delivery_close(handle:*mut std::ffi::c_void)->i32;
    fn mlv_identity_application_source_read(handle:*mut std::ffi::c_void,part:u32,offset:u64,bytes:*mut u8,capacity:usize,read_bytes:*mut usize)->i32;
}
impl Delivery{
    fn check(&self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_application_delivery_check(self.handle.ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    fn revalidate(&mut self)->Result<(),Error>{
        #[cfg(target_os="macos")]{let mut facts=std::array::from_fn(|_|NativeObservation::default());native_result(unsafe{mlv_identity_application_delivery_revalidate(self.handle.ok_or(Error::Snapshot)?.as_ptr(),facts.as_mut_ptr())})?;admit_application(&self.expected,facts)}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    fn close(mut self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_application_delivery_close(self.handle.take().ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{let _=&mut self;Err(Error::Unavailable)}
    }
}
impl Drop for Delivery{fn drop(&mut self){
    #[cfg(target_os="macos")]if let Some(handle)=self.handle.take(){unsafe{mlv_identity_application_delivery_close(handle.as_ptr());}}
}}
pub struct InstalledApplicationObservation{inner:Delivery}
impl InstalledApplicationObservation{
    pub fn matches(&self,expected:&ExpectedInstalledApplication)->bool{self.inner.expected==*expected}
    pub fn check(&self)->Result<(),Error>{self.inner.check()}
    pub fn revalidate(&mut self)->Result<(),Error>{self.inner.revalidate()}
    pub fn close(self)->Result<(),Error>{self.inner.close()}
}
/// Also usable by the non-Root containing app. Read-only access does not prove
/// App Sandbox access; any permission or native metadata failure refuses.
pub fn inspect_installed_application(expected:&ExpectedInstalledApplication)->Result<InstalledApplicationObservation,Error>{
    #[cfg(target_os="macos")]{
        let mut handle=std::ptr::null_mut();let mut facts=std::array::from_fn(|_|NativeObservation::default());
        native_result(unsafe{mlv_identity_application_installed_open(&expected.native,&mut handle,facts.as_mut_ptr())})?;
        let inner=Delivery{expected:expected.clone(),handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit_application(expected,facts){let _=inner.close();return Err(error);}Ok(InstalledApplicationObservation{inner})
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}
/// Root-only, fixed pending path with a private outer directory and public
/// descendant modes. This retained handle must close before publication.
pub struct StagedApplicationObservation{inner:Delivery}
impl StagedApplicationObservation{
    pub fn matches(&self,expected:&ExpectedInstalledApplication)->bool{self.inner.expected==*expected}
    pub fn check(&self)->Result<(),Error>{self.inner.check()}
    pub fn revalidate(&mut self)->Result<(),Error>{self.inner.revalidate()}
    pub fn close(self)->Result<(),Error>{self.inner.close()}
}
pub fn inspect_staged_application(expected:&ExpectedInstalledApplication)->Result<StagedApplicationObservation,Error>{
    #[cfg(target_os="macos")]{
        let mut handle=std::ptr::null_mut();let mut facts=std::array::from_fn(|_|NativeObservation::default());
        native_result(unsafe{mlv_identity_application_staged_open(&expected.native,&mut handle,facts.as_mut_ptr())})?;
        let inner=Delivery{expected:expected.clone(),handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit_application(expected,facts){let _=inner.close();return Err(error);}Ok(StagedApplicationObservation{inner})
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}

/// Root-only observation of the fixed update destination before its owned
/// move. This grants neither a source reader nor installed/active admission.
pub struct ReplacementApplicationObservation{inner:Delivery}
impl ReplacementApplicationObservation{
    pub fn matches(&self,expected:&ExpectedInstalledApplication)->bool{self.inner.expected==*expected}
    pub fn check(&self)->Result<(),Error>{self.inner.check()}
    pub fn revalidate(&mut self)->Result<(),Error>{self.inner.revalidate()}
    pub fn close(self)->Result<(),Error>{self.inner.close()}
}
pub fn inspect_replacement_application(expected:&ExpectedInstalledApplication)->Result<ReplacementApplicationObservation,Error>{
    #[cfg(target_os="macos")]{
        let mut handle=std::ptr::null_mut();let mut facts=std::array::from_fn(|_|NativeObservation::default());
        native_result(unsafe{mlv_identity_application_replacement_open(&expected.native,&mut handle,facts.as_mut_ptr())})?;
        let inner=Delivery{expected:expected.clone(),handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit_application(expected,facts){let _=inner.close();return Err(error);}Ok(ReplacementApplicationObservation{inner})
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}

pub struct ApplicationsParentObservation{
    #[cfg(target_os="macos")]handle:Option<std::ptr::NonNull<std::ffi::c_void>>,
}
#[cfg(target_os="macos")]
unsafe extern "C"{
    fn mlv_identity_applications_parent_open(handle:*mut *mut std::ffi::c_void)->i32;
    fn mlv_identity_applications_parent_check(handle:*mut std::ffi::c_void)->i32;
    fn mlv_identity_applications_parent_fd(handle:*mut std::ffi::c_void)->i32;
    fn mlv_identity_applications_parent_close(handle:*mut std::ffi::c_void)->i32;
}
impl ApplicationsParentObservation{
    pub fn check(&self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_applications_parent_check(self.handle.ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    /// Borrowed only; the owner must explicitly close after the last observer.
    pub fn directory(&self)->Result<std::os::fd::BorrowedFd<'_>,Error>{
        self.check()?;
        #[cfg(target_os="macos")]{let fd=unsafe{mlv_identity_applications_parent_fd(self.handle.ok_or(Error::Snapshot)?.as_ptr())};if fd<0{return Err(Error::Snapshot);}Ok(unsafe{std::os::fd::BorrowedFd::borrow_raw(fd)})}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
    pub fn close(mut self)->Result<(),Error>{
        #[cfg(target_os="macos")]{native_result(unsafe{mlv_identity_applications_parent_close(self.handle.take().ok_or(Error::Snapshot)?.as_ptr())})}
        #[cfg(not(target_os="macos"))]{let _=&mut self;Err(Error::Unavailable)}
    }
}
impl Drop for ApplicationsParentObservation{fn drop(&mut self){
    #[cfg(target_os="macos")]if let Some(h)=self.handle.take(){unsafe{mlv_identity_applications_parent_close(h.as_ptr());}}
}}
/// The only writable-by-group ancestor exception is the actual OS Applications
/// directory. Root-only, named APFS/ownership/ACL anchors remain retained.
pub fn inspect_applications_parent()->Result<ApplicationsParentObservation,Error>{
    #[cfg(target_os="macos")]{let mut handle=std::ptr::null_mut();native_result(unsafe{mlv_identity_applications_parent_open(&mut handle)})?;Ok(ApplicationsParentObservation{handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)})}
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}
pub struct ApplicationSourceObservation{inner:Delivery,parts:[ApplicationSourcePart;APPLICATION_FILES]}
impl ApplicationSourceObservation{
    pub fn matches(&self,expected:&ExpectedInstalledApplication)->bool{self.inner.expected==*expected}
    pub fn parts(&self)->&[ApplicationSourcePart;APPLICATION_FILES]{&self.parts}
    pub fn check(&self)->Result<(),Error>{self.inner.check()}
    pub fn revalidate(&mut self)->Result<(),Error>{self.inner.revalidate()}
    pub fn close(self)->Result<(),Error>{self.inner.close()}
    pub fn read(&self,file:ApplicationFile,offset:u64,bytes:&mut[u8])->Result<usize,Error>{
        if bytes.is_empty()||bytes.len()>65536||offset>self.parts[file.index()].bytes{return Err(Error::Expected);}
        #[cfg(target_os="macos")]{let mut got=0;native_result(unsafe{mlv_identity_application_source_read(self.inner.handle.ok_or(Error::Snapshot)?.as_ptr(),file.0,offset,bytes.as_mut_ptr(),bytes.len(),&mut got)})?;
            if got>bytes.len()||got as u64>self.parts[file.index()].bytes-offset{return Err(Error::Snapshot);}Ok(got)}
        #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
    }
}
/// Private fixed Root-only incoming tree. Supervise blocking native/filesystem
/// work and serialize installation; this does not authorize copying or running.
pub fn inspect_application_source(expected:&ExpectedInstalledApplication)->Result<ApplicationSourceObservation,Error>{
    #[cfg(target_os="macos")]{
        let mut handle=std::ptr::null_mut();let mut facts=std::array::from_fn(|_|NativeObservation::default());let mut parts=std::array::from_fn(|_|ApplicationSourcePart::default());
        native_result(unsafe{mlv_identity_application_source_open(&expected.native,&mut handle,facts.as_mut_ptr(),parts.as_mut_ptr())})?;
        let inner=Delivery{expected:expected.clone(),handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit_application(expected,facts).and_then(|_|admit_parts(expected,&parts)){let _=inner.close();return Err(error);}Ok(ApplicationSourceObservation{inner,parts})
    }
    #[cfg(not(target_os="macos"))]{let _=expected;Err(Error::Unavailable)}
}

/// All files and their original native descriptors at one private release
/// location. This is not the active application or a factory signing capture.
pub struct ReleaseApplicationObservation{inner:ApplicationSourceObservation,location:ReleaseLocation}
impl ReleaseApplicationObservation{
    pub fn matches(&self,expected:&ExpectedInstalledApplication,location:&ReleaseLocation)->bool{self.inner.matches(expected)&&self.location==*location}
    pub fn parts(&self)->&[ApplicationSourcePart;APPLICATION_FILES]{self.inner.parts()}
    pub fn check(&self)->Result<(),Error>{self.inner.check()}
    pub fn revalidate(&mut self)->Result<(),Error>{self.inner.revalidate()}
    pub fn read(&self,file:ApplicationFile,offset:u64,bytes:&mut[u8])->Result<usize,Error>{self.inner.read(file,offset,bytes)}
    pub fn close(self)->Result<(),Error>{self.inner.close()}
}
pub fn inspect_release_application(expected:&ExpectedInstalledApplication,location:&ReleaseLocation)->Result<ReleaseApplicationObservation,Error>{
    let _=expected.release_path(location)?;
    #[cfg(target_os="macos")]{
        unsafe extern "C"{fn mlv_identity_release_application_open(expected:*const NativeInstalledApplication,location:*const ReleaseLocation,handle:*mut *mut std::ffi::c_void,output:*mut NativeObservation,parts:*mut ApplicationSourcePart)->i32;}
        let mut handle=std::ptr::null_mut();let mut facts=std::array::from_fn(|_|NativeObservation::default());let mut parts=std::array::from_fn(|_|ApplicationSourcePart::default());
        native_result(unsafe{mlv_identity_release_application_open(&expected.native,location,&mut handle,facts.as_mut_ptr(),parts.as_mut_ptr())})?;
        let inner=Delivery{expected:expected.clone(),handle:Some(std::ptr::NonNull::new(handle).ok_or(Error::Snapshot)?)};
        if let Err(error)=admit_application(expected,facts).and_then(|_|admit_parts(expected,&parts)){let _=inner.close();return Err(error);}
        Ok(ReleaseApplicationObservation{inner:ApplicationSourceObservation{inner,parts},location:location.clone()})
    }
    #[cfg(not(target_os="macos"))]{Err(Error::Unavailable)}
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod release_tests{
    use super::*;
    #[test]fn release_application_location_keeps_complete_inventory_and_private_stage(){
        for edition in [Edition::Community,Edition::Commercial]{
            let e=ExpectedInstalledApplication::new(edition,"AAAAAAAAAA","9.99.2",&"11".repeat(32),Architecture::Arm64,std::array::from_fn(|i|CapturedReviewPart::new(4096,&hex(&[i as u8+1;32])).unwrap()),[[7;20],[8;20]],[[9;20],[10;20],[11;20]],[7;20]).unwrap();
            for stage in [ReleaseStage::Source,ReleaseStage::Staging]{
                let location=ReleaseLocation::new("12345678-1234-4234-9234-123456789abc",stage).unwrap();
                assert_eq!(e.release_path(&location).unwrap(),location.path(edition).unwrap().join(e.name()));assert_eq!(e.nodes().unwrap().len(),APPLICATION_NODES);
                assert_ne!(e.release_path(&location).unwrap(),e.path());assert_ne!(e.release_path(&location).unwrap(),e.source_path());assert_ne!(e.release_path(&location).unwrap(),e.staging_path());
                #[cfg(not(target_os="macos"))]assert!(matches!(inspect_release_application(&e,&location),Err(Error::Unavailable)));
            }
        }
    }
}
