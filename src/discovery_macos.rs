//! Opt-in installation metadata only. Bundle declarations never prove code identity.
use milvago_discovery_collector::{self as collector, Budget};
use milvago_discovery_engine::{CoverageStatus, Entity, EntityKind, Field, Snapshot, Source};
use std::{collections::BTreeMap, ffi::{CStr,CString,OsString}, fs::File,
    io::{Read,Write}, os::{fd::{AsRawFd,FromRawFd},unix::ffi::{OsStrExt,OsStringExt}},
    path::Path, process::{Child,Command,Stdio}, time::Duration};

const INPUT_LIMIT:usize=65536;
const NAME_LIMIT:usize=160;
const NODE_LIMIT:usize=4096;
const PAGE:usize=32;
type Result<T> = std::result::Result<T,&'static str>;

fn child_directory(parent:&File,name:&std::ffi::OsStr)->Result<File>{
    let name=CString::new(name.as_bytes()).map_err(|_|"invalid_bundle_path")?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),libc::O_RDONLY|libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC)};
    if fd<0{return Err("bundle_unavailable");}Ok(unsafe{File::from_raw_fd(fd)})
}
fn directory(path:&Path)->Result<File>{
    // Walk every component: a no-follow leaf alone does not constrain ancestors.
    if !path.is_absolute(){return Err("invalid_bundle_path");}
    let mut at=File::open("/").map_err(|_|"bundle_unavailable")?;
    for part in path.components(){match part{
        std::path::Component::RootDir=>{},
        std::path::Component::Normal(name)=>at=child_directory(&at,name)?,
        _=>return Err("invalid_bundle_path"),
    }}Ok(at)
}
struct Directory(*mut libc::DIR);
impl Drop for Directory{fn drop(&mut self){unsafe{libc::closedir(self.0);}}}
fn entries(file:&File,budget:&Budget<'_>,visited:&mut usize)->Result<Vec<OsString>>{
    let duplicate=unsafe{libc::fcntl(file.as_raw_fd(),libc::F_DUPFD_CLOEXEC,3)};
    if duplicate<0{return Err("bundle_unavailable");}
    let raw=unsafe{libc::fdopendir(duplicate)};
    if raw.is_null(){unsafe{libc::close(duplicate);}return Err("bundle_unavailable");}
    let held=Directory(raw);let mut names=Vec::new();
    loop{
        budget.check()?;
        #[cfg(target_os="macos")] unsafe{*libc::__error()=0;}
        #[cfg(target_os="linux")] unsafe{*libc::__errno_location()=0;}
        let row=unsafe{libc::readdir(held.0)};
        if row.is_null(){
            if std::io::Error::last_os_error().raw_os_error()!=Some(0){return Err("bundle_unavailable");}break;
        }
        let name=unsafe{CStr::from_ptr(std::ptr::addr_of!((*row).d_name).cast())}.to_bytes();
        if name==b"."||name==b".."{continue;}
        *visited+=1;if *visited>NODE_LIMIT{return Err("bundle_index_limit");}
        names.push(OsString::from_vec(name.to_vec()));
    }
    names.sort();Ok(names)
}
#[derive(Clone,PartialEq,Eq,PartialOrd,Ord)]
struct Candidate{root:usize,parts:Vec<OsString>}
fn index(root:usize,at:&File,parts:&mut Vec<OsString>,out:&mut Vec<Candidate>,visited:&mut usize,budget:&Budget<'_>)->Result<()>{
    for name in entries(at,budget,visited)?{
        budget.check()?;
        // Never follow a link, including intermediate folders and .app entries.
        let Ok(child)=child_directory(at,&name)else{continue;};
        parts.push(name.clone());
        if name.as_bytes().get(name.as_bytes().len().saturating_sub(4)..).is_some_and(|s|s.eq_ignore_ascii_case(b".app")){
            out.push(Candidate{root,parts:parts.clone()});
        }else if parts.len()<3{index(root,&child,parts,out,visited,budget)?;}
        parts.pop();
    }Ok(())
}
fn metadata(file:&File)->std::io::Result<(u64,u64,u64,u32,u64,i64,i64,i64,i64)>{
    use std::os::unix::fs::MetadataExt;
    let m=file.metadata()?;Ok((m.dev(),m.ino(),m.len(),m.mode(),m.nlink(),m.mtime(),m.mtime_nsec(),m.ctime(),m.ctime_nsec()))
}
fn information(root:&File,parts:&[OsString],budget:&Budget<'_>)->Result<zeroize::Zeroizing<Vec<u8>>>{
    use std::os::unix::fs::MetadataExt;
    let mut at=root.try_clone().map_err(|_|"bundle_unavailable")?;
    for name in parts{budget.check()?;at=child_directory(&at,name)?;}
    at=child_directory(&at,std::ffi::OsStr::new("Contents"))?;
    let fd=unsafe{libc::openat(at.as_raw_fd(),c"Info.plist".as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0{return Err("bundle_unavailable");}let mut file=unsafe{File::from_raw_fd(fd)};
    let before=file.metadata().map_err(|_|"bundle_unavailable")?;
    if !before.is_file()||before.nlink()!=1||before.len()==0||before.len()>INPUT_LIMIT as u64{return Err("invalid_bundle_metadata");}
    let identity=metadata(&file).map_err(|_|"bundle_unavailable")?;
    let mut bytes=zeroize::Zeroizing::new(Vec::new());let mut buffer=zeroize::Zeroizing::new([0;4096]);
    loop{budget.check()?;let n=file.read(&mut buffer[..]).map_err(|_|"invalid_bundle_metadata")?;if n==0{break;}if bytes.len()+n>INPUT_LIMIT{return Err("invalid_bundle_metadata");}bytes.extend_from_slice(&buffer[..n]);}
    if bytes.len()!=before.len()as usize||metadata(&file).map_err(|_|"bundle_unavailable")?!=identity{return Err("changed_bundle_metadata");}
    budget.check()?;Ok(bytes)
}
fn executable(bytes:&[u8])->Result<String>{
    let value=std::str::from_utf8(bytes).map_err(|_|"invalid_bundle_executable")?;
    if value.is_empty()||value.len()>NAME_LIMIT||matches!(value,"."|"..")||value.chars().any(|c|c.is_control()||matches!(c,'/'|'\\')){return Err("invalid_bundle_executable");}
    Ok(value.to_ascii_lowercase())
}
trait Extractor{fn extract(&self,input:&[u8],budget:&Budget<'_>)->Result<Vec<u8>>;}
struct Owned{child:Child,active:bool}
impl Drop for Owned{fn drop(&mut self){if self.active{let _=self.child.kill();let _=self.child.wait();}}}
fn nonblocking(fd:i32)->Result<()>{
    let flags=unsafe{libc::fcntl(fd,libc::F_GETFL)};
    if flags<0||unsafe{libc::fcntl(fd,libc::F_SETFL,flags|libc::O_NONBLOCK)}<0{return Err("bundle_parser_unavailable");}Ok(())
}
fn capture(command:Command,input:&[u8],budget:&Budget<'_>)->Result<Vec<u8>>{
    if input.is_empty()||input.len()>INPUT_LIMIT{return Err("invalid_bundle_metadata");}budget.check()?;
    let mut owned=Owned{child:crate::child_process::spawn(command).map_err(|_|"bundle_parser_unavailable")?,active:true};
    let mut stdin=Some(owned.child.stdin.take().ok_or("bundle_parser_unavailable")?);
    let mut stdout=owned.child.stdout.take().ok_or("bundle_parser_unavailable")?;
    nonblocking(stdin.as_ref().unwrap().as_raw_fd())?;nonblocking(stdout.as_raw_fd())?;
    let mut offset=0;let mut bytes=Vec::new();let mut status=None;let mut eof=false;
    loop{
        budget.check()?;
        if let Some(pipe)=stdin.as_mut(){match pipe.write(&input[offset..]){
            Ok(0)=>return Err("bundle_parser_failed"),Ok(n)=>offset+=n,
            Err(e)if matches!(e.kind(),std::io::ErrorKind::WouldBlock|std::io::ErrorKind::Interrupted)=>{},Err(_)=>return Err("bundle_parser_failed"),
        }if offset==input.len(){stdin=None;}}
        let mut buffer=[0;256];
        loop{budget.check()?;match stdout.read(&mut buffer){
            Ok(0)=>{eof=true;break;},Ok(n)=>{if bytes.len()+n>NAME_LIMIT{return Err("bundle_parser_output_limit");}bytes.extend_from_slice(&buffer[..n]);},
            Err(e)if e.kind()==std::io::ErrorKind::WouldBlock=>break,
            Err(e)if e.kind()==std::io::ErrorKind::Interrupted=>continue,Err(_)=>return Err("bundle_parser_failed"),
        }}
        if status.is_none(){if let Some(done)=owned.child.try_wait().map_err(|_|"bundle_parser_failed")?{owned.active=false;status=Some(done);}}
        if let Some(done)=status{if !done.success()||offset!=input.len(){return Err("bundle_parser_failed");}if eof{budget.check()?;return Ok(bytes);}}
        std::thread::sleep(Duration::from_millis(2));
    }
}
#[cfg(all(target_os="macos",feature="portable-proxy"))]
struct Native;
#[cfg(all(target_os="macos",feature="portable-proxy"))]
impl Extractor for Native{
    fn extract(&self,input:&[u8],budget:&Budget<'_>)->Result<Vec<u8>>{
        let path=Path::new("/usr/bin/plutil");
        let held=crate::protected_unix::verify(path,crate::protected_unix::Leaf::Executable).map_err(|_|"bundle_parser_unavailable")?;
        let original=metadata(&held).map_err(|_|"bundle_parser_unavailable")?;
        let mut command=Command::new(path);
        command.args(["-extract","CFBundleExecutable","raw","-expect","string","-n","--","-"])
            .env_clear().env("PATH","/usr/bin:/bin").env("HOME","/var/empty").env("TMPDIR","/var/empty").env("LANG","C").env("LC_ALL","C")
            .current_dir("/").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
        let output=capture(command,input,budget)?;
        let named=crate::protected_unix::verify(path,crate::protected_unix::Leaf::Executable).map_err(|_|"bundle_parser_unavailable")?;
        if metadata(&held).map_err(|_|"bundle_parser_unavailable")?!=original||metadata(&named).map_err(|_|"bundle_parser_unavailable")?!=original{return Err("bundle_parser_changed");}
        budget.check()?;Ok(output)
    }
}
fn scan(snapshot:&mut Snapshot,cursor:&mut usize,roots:&[&Path],budget:&Budget<'_>,extractor:&impl Extractor)->Result<()>{
    let mut held=Vec::new();let mut candidates=Vec::new();let mut visited=0;
    for root in roots{budget.check()?;if let Ok(file)=directory(root){let n=held.len();index(n,&file,&mut Vec::new(),&mut candidates,&mut visited,budget)?;held.push(file);}}
    if held.is_empty(){return Err("bundle_unavailable");}candidates.sort();
    if candidates.is_empty(){*cursor=0;return Ok(());}
    let host=collector::identity("host",&[&snapshot.scope]);
    if !snapshot.entities.iter().any(|e|e.id==host){if snapshot.entities.len()>=milvago_discovery_engine::MAX_ENTITIES{return Err("bundle_index_limit");}snapshot.entities.push(Entity{id:host.clone(),display:None,kind:EntityKind::Host});}
    let start=*cursor%candidates.len();let mut seen=std::collections::BTreeSet::new();let mut fields=collector::FieldBudget::new(snapshot);
    for step in 0..PAGE.min(candidates.len()){
        budget.check()?;let at=(start+step)%candidates.len();*cursor=(at+1)%candidates.len();let candidate=&candidates[at];
        let Ok(input)=information(&held[candidate.root],&candidate.parts,budget)else{continue;};
        let item=budget.child(Duration::from_millis(200));
        let raw=match extractor.extract(&input,&item){Ok(raw)=>raw,Err("bundle_parser_unavailable"|"bundle_parser_changed")=>return Err("bundle_unavailable"),Err(_)=>continue};
        if item.check().is_err(){continue;}
        let Ok(name)=executable(&raw)else{continue;};
        if !seen.insert(name.clone()){continue;}
        budget.check()?;
        if !fields.insert(snapshot,&host,Source::Installation,BTreeMap::from([(Field::Package,vec![name])])){return Err("bundle_index_limit");}
    }budget.check()
}
fn collect_with(snapshot:&mut Snapshot,cursor:&mut usize,roots:&[&Path],budget:&Budget<'_>,extractor:&impl Extractor){
    let status=match scan(snapshot,cursor,roots,budget,extractor){
        Ok(())=>CoverageStatus::Partial,Err("timeout"|"cancelled")=>CoverageStatus::Timeout,
        Err("bundle_index_limit")=>CoverageStatus::Saturated,Err("bundle_unavailable")=>CoverageStatus::Unavailable,Err(_)=>CoverageStatus::Partial,
    };
    // This covers system-wide bundles, not CLI/Homebrew or other users' homes.
    collector::coverage(snapshot,"installed-packages",status,false);
}
#[cfg(target_os="macos")]
pub(crate) fn collect(snapshot:&mut Snapshot,cursor:&mut usize,budget:&Budget<'_>){
    // The supported service initializes the descriptor policy before workers.
    // Minimal builds cannot silently fall back to an unsealed subprocess.
    #[cfg(feature="portable-proxy")]
    collect_with(snapshot,cursor,&[Path::new("/Applications"),Path::new("/System/Applications")],budget,&Native);
    #[cfg(not(feature="portable-proxy"))]
    {let _=(cursor,budget);collector::coverage(snapshot,"installed-packages",CoverageStatus::Unavailable,false);}
}

#[cfg(test)]
#[path="discovery_macos_tests.rs"]
mod tests;
