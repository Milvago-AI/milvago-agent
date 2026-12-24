mod model;
mod launcher;
#[cfg(target_os="macos")]
mod native;
#[cfg(target_os="macos")]
mod launcher_native;

fn launcher_mode(mut arguments:impl Iterator<Item=std::ffi::OsString>)->Option<bool>{
    let _=arguments.next();
    match (arguments.next(),arguments.next()){
        (None,None)=>Some(false),
        (Some(mode),None)if mode=="--resident-launcher"=>Some(true),
        _=>None,
    }
}
fn main(){
    #[cfg(target_os="macos")]
    {
        match launcher_mode(std::env::args_os()){
            Some(false)=>native::run(),
            Some(true)=>launcher_native::run(),
            _=>std::process::exit(1),
        }
        agent::proxy::worker::wait_for_workers();
    }
    #[cfg(not(target_os="macos"))]
    std::process::exit(1);
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn review_launcher_mode_accepts_only_an_empty_command_or_the_fixed_flag(){
        let args=|values:&[&str]|values.iter().map(|value|std::ffi::OsString::from(*value)).collect::<Vec<_>>().into_iter();
        assert_eq!(launcher_mode(args(&["app"])),Some(false));
        assert_eq!(launcher_mode(args(&["app","--resident-launcher"])),Some(true));
        for values in [&["app","--resident-launcher","https://example.invalid/"][..],&["app","--bundle=/tmp/other.app"],&["app","--approve"],&["app",""]]{
            assert_eq!(launcher_mode(args(values)),None);
        }
    }
    #[cfg(unix)]
    #[test]
    fn review_launcher_mode_refuses_non_unicode_and_binary_arguments(){
        use std::os::unix::ffi::OsStringExt;
        assert_eq!(launcher_mode(vec!["app".into(),std::ffi::OsString::from_vec(vec![0xff,0x00,0x80])].into_iter()),None);
    }
}
