//! Minimal fixed-role entry before any service state or worker is opened.
fn numeric(value:&std::ffi::OsStr)->crate::Result<u32>{
    let text=value.to_str().ok_or("macOS service numeric identity required")?;
    if text.is_empty()||text.len()>10||text.starts_with('0')||!text.bytes().all(|v|v.is_ascii_digit()){
        return Err("macOS service numeric identity required".into());
    }
    text.parse::<u32>().ok().filter(|value|*value<=i32::MAX as u32)
        .ok_or_else(||"macOS service numeric identity required".into())
}
pub(super) fn request(uid:&std::ffi::OsStr,gid:&std::ffi::OsStr)->crate::Result<(u32,u32)>{Ok((numeric(uid)?,numeric(gid)?))}

#[cfg(target_os="macos")]
pub(super) fn begin(uid:&std::ffi::OsStr,gid:&std::ffi::OsStr)->crate::Result<()>{
    let(uid,gid)=request(uid,gid)?;
    super::policy::installation::begin_service(uid,gid)
}
#[cfg(target_os="macos")]
pub(super) fn verify()->crate::Result<()>{
    super::policy::installation::verify_service_credentials(unsafe{libc::getuid()},unsafe{libc::getgid()})
}

// This wait coordinates the first watch pass only. IPC and authenticated
// health probes are already running. A timeout resumes normal synchronization.
// The installer still requires both exact commitments and its original deadline.
fn wait_for_checks(
    writer:&std::fs::File,
    mut stop_or_timeout:impl FnMut()->bool,
)->std::io::Result<()>{
    while !stop_or_timeout() {
        match fs2::FileExt::try_lock_exclusive(writer){
            Ok(())=>break,
            Err(error) if error.kind()==std::io::ErrorKind::WouldBlock=>
                std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(error)=>return Err(error),
        }
    }
    Ok(())
}

#[cfg(target_os="macos")]
pub(super) fn before_watch(home:&std::path::Path,stop:&std::sync::atomic::AtomicBool)->crate::Result<()>{
    if !super::service_health::installed_home(home){return Err("unexpected service state directory".into());}
    let root=crate::protected_unix::Directory::open(home.parent().ok_or("missing installation directory")?,0,false)?;
    // The usual non-truncating, write-only descriptor. Its lock is advisory
    // and grants no right to publish or apply a policy.
    let writer=root.tls_policy_input(unsafe{libc::getegid()},true)?;
    let start=std::time::Instant::now();
    let result=wait_for_checks(&writer,||super::service_stopping(stop)||start.elapsed()>=std::time::Duration::from_secs(30));
    let closed=super::tls_policy_mailbox::close(writer);
    root.close()?;
    result?;
    closed?;
    Ok(())
}

#[cfg(test)]
mod tests{
    #[test]
    fn macos_service_refresh_wait_is_bounded_and_preserves_concurrent_readers(){
        use std::fs::{File,OpenOptions};
        let tmp=tempfile::tempdir().unwrap();
        let path=tmp.path().join("mailbox");
        std::fs::write(&path,b"unchanged").unwrap();
        let reader=||File::open(&path).unwrap();
        let writer=OpenOptions::new().write(true).open(&path).unwrap();
        let installer=reader();
        fs2::FileExt::try_lock_shared(&installer).unwrap();
        let maintenance=reader();
        fs2::FileExt::try_lock_shared(&maintenance).unwrap();
        let mut calls=0;
        super::wait_for_checks(&writer,||{calls+=1;calls==2}).unwrap();
        assert_eq!(calls,2);
        // Keep duplicates alive as a parallel child would between fork and exec.
        let _installer_copy=installer.try_clone().unwrap();
        let _maintenance_copy=maintenance.try_clone().unwrap();
        fs2::FileExt::unlock(&installer).unwrap();
        drop(installer);
        assert_eq!(fs2::FileExt::try_lock_exclusive(&writer).unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
        fs2::FileExt::unlock(&maintenance).unwrap();
        drop(maintenance);
        super::wait_for_checks(&writer,||{calls+=1;calls>4}).unwrap();
        assert_eq!(calls,3);
        assert_eq!(fs2::FileExt::try_lock_shared(&reader()).unwrap_err().kind(),std::io::ErrorKind::WouldBlock);
        fs2::FileExt::unlock(&writer).unwrap();
        super::super::tls_policy_mailbox::close(writer).unwrap();
        fs2::FileExt::try_lock_shared(&reader()).unwrap();
        assert_eq!(std::fs::read(path).unwrap(),b"unchanged");
    }

    use super::*;
    use std::ffi::OsStr;
    #[test]fn macos_service_startup_accepts_distinct_bounded_numeric_ids(){
        for(uid,gid)in [("1","2"),("42001","42002"),("2147483647","2147483647")]{
            assert_eq!(request(OsStr::new(uid),OsStr::new(gid)).unwrap(),(uid.parse::<u32>().unwrap(),gid.parse::<u32>().unwrap()));
        }
    }
    #[test]fn macos_service_startup_refuses_names_root_noncanonical_and_overflow(){
        for value in ["","0","00","042001","-1","+1","1.0","1 "," 1","2147483648","4294967296","999999999999999","root","image/png","１","1\0"]{
            for(uid,gid)in [(value,"42001"),("42001",value)]{assert!(request(OsStr::new(uid),OsStr::new(gid)).is_err());}
        }
    }
    #[cfg(unix)]
    #[test]fn macos_service_startup_refuses_non_utf8_ids(){
        use std::os::unix::ffi::OsStrExt;
        assert!(request(OsStr::from_bytes(b"42\xff"),OsStr::new("42001")).is_err());
        assert!(request(OsStr::new("42001"),OsStr::from_bytes(b"42\xff")).is_err());
    }
}
