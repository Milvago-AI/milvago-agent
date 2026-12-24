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

#[cfg(test)]
mod tests{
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
