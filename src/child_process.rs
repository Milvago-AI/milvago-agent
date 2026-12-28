//! Keep explicit command stdio while closing other descriptors at exec on the
//! opt-in Mac service. Mark, never close: Rust needs its exec-error pipe.
//! Inherited signal handlers must not open descriptors between the seal and exec.
use std::{io,process::{Child,Command}};

/// Consumes the command so callbacks cannot accumulate across repeated launches.
/// Trusted callers must configure explicit stdio.
/// No callback may be appended after this call. Default builds retain std spawn.
pub fn spawn(mut command:Command)->io::Result<Child>{
    #[cfg(all(target_os="macos",feature="portable-proxy"))]
    confined::prepare(&mut command)?;
    command.spawn()
}

#[cfg(all(target_os="macos",feature="portable-proxy"))]
pub(crate) fn initialize()->io::Result<()>{confined::policy().map(|_|())}

#[cfg(any(all(target_os="macos",feature="portable-proxy"),all(test,unix)))]
#[cfg_attr(not(target_os = "macos"), allow(dead_code))]
mod confined{
    use super::*;
    use std::{os::unix::process::CommandExt,sync::OnceLock};
    const FD_LIMIT:i32=16384;
    pub(super) struct Policy{uid:u32}
    fn denied()->io::Error{io::ErrorKind::PermissionDenied.into()}
    fn identity(real:u32,effective:u32)->io::Result<u32>{
        if real==0||real==u32::MAX||real!=effective{Err(denied())}else{Ok(real)}
    }
    fn startup_observation(pid:u32,observed_pid:u32,real:u32,effective:u32,saved:u32,threads:i32)->io::Result<u32>{
        let uid=identity(real,effective)?;
        if pid==0||pid!=observed_pid||saved!=uid||threads!=1{return Err(denied());}
        Ok(uid)
    }
    fn startup_identity()->io::Result<u32>{
        let uid=identity(unsafe{libc::getuid()},unsafe{libc::geteuid()})?;
        #[cfg(target_os="macos")]
        {
            // A reserved FD is invisible in /dev/fd. Refuse a late first call:
            // another thread could finish an open begun before the limit fell.
            let mut info=unsafe{std::mem::zeroed::<libc::proc_taskallinfo>()};
            let size=std::mem::size_of_val(&info) as i32;
            let pid=unsafe{libc::getpid()};
            if unsafe{libc::proc_pidinfo(pid,libc::PROC_PIDTASKALLINFO,0,
                (&mut info as *mut libc::proc_taskallinfo).cast(),size)}!=size{return Err(denied());}
            if startup_observation(pid as u32,info.pbsd.pbi_pid,info.pbsd.pbi_ruid,
                info.pbsd.pbi_uid,info.pbsd.pbi_svuid,info.ptinfo.pti_threadnum)?!=uid{return Err(denied());}
        }
        Ok(uid)
    }
    fn bound(hard:libc::rlim_t)->io::Result<()>{
        if !(64..=FD_LIMIT as libc::rlim_t).contains(&hard){return Err(denied());}Ok(())
    }
    fn limits()->io::Result<libc::rlimit>{
        let mut limits=libc::rlimit{rlim_cur:0,rlim_max:0};
        if unsafe{libc::getrlimit(libc::RLIMIT_NOFILE,&mut limits)}!=0{return Err(io::Error::last_os_error());}
        Ok(limits)
    }
    fn hard_limit()->io::Result<()>{bound(limits()?.rlim_max)}
    fn limit_plan(limits:libc::rlimit)->io::Result<libc::rlimit>{
        if limits.rlim_cur<64||limits.rlim_cur>limits.rlim_max{return Err(denied());}
        let hard=limits.rlim_max.min(FD_LIMIT as libc::rlim_t);bound(hard)?;
        Ok(libc::rlimit{rlim_cur:limits.rlim_cur.min(hard),rlim_max:hard})
    }
    fn constrain_limit()->io::Result<()>{
        let before=limits()?;let wanted=limit_plan(before)?;
        if (before.rlim_cur,before.rlim_max)!=(wanted.rlim_cur,wanted.rlim_max)
            &&unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&wanted)}!=0{return Err(io::Error::last_os_error());}
        let after=limits()?;
        if (after.rlim_cur,after.rlim_max)!=(wanted.rlim_cur,wanted.rlim_max){return Err(denied());}
        Ok(())
    }
    fn descriptors(names:impl Iterator<Item=io::Result<std::ffi::OsString>>)->io::Result<()>{
        for (count,name) in names.enumerate(){
            if count>=FD_LIMIT as usize{return Err(denied());}
            let name=name?;let text=name.to_str().ok_or_else(denied)?;
            let fd=text.parse::<u32>().map_err(|_|denied())?;
            if fd>=FD_LIMIT as u32||text!=fd.to_string(){return Err(denied());}
        }
        Ok(())
    }
    fn load()->io::Result<Policy>{
        let uid=startup_identity()?;constrain_limit()?;
        // A lowered hard limit does not close an older inherited high FD. Once
        // this scan passes, the nonroot hard limit prevents new out-of-range FDs.
        descriptors(std::fs::read_dir("/dev/fd")?.map(|entry|entry.map(|entry|entry.file_name())))?;
        hard_limit()?;
        if startup_identity()?!=uid{return Err(denied());}
        Ok(Policy{uid})
    }
    pub(super) fn policy()->io::Result<&'static Policy>{
        // Initialize before workers: lower this process's limits only. launchd's
        // NumberOfFiles for a system daemon also changes global kernel limits.
        // A failure, including a late first call, requires a fresh service exec.
        static POLICY:OnceLock<Result<Policy,io::ErrorKind>>=OnceLock::new();
        POLICY.get_or_init(||load().map_err(|error|error.kind())).as_ref().map_err(|kind|(*kind).into())
    }
    pub(super) fn prepare(command:&mut Command)->io::Result<()>{
        let uid=policy()?.uid;
        hard_limit()?;
        if identity(unsafe{libc::getuid()},unsafe{libc::geteuid()})?!=uid{return Err(denied());}
        seal(command,uid);Ok(())
    }
    fn seal(command:&mut Command,uid:u32){
        // This is the last callback, installed immediately before spawn. Rust
        // sets up stdio first and chooses fork/exec when pre_exec is present.
        unsafe{command.pre_exec(move||{
            // No allocation, locks or formatting after fork. Darwin's public
            // getrlimit is a thin libkernel syscall wrapper (not a general
            // POSIX promise about this function on every platform).
            if libc::getuid()!=uid||libc::geteuid()!=uid{return Err(io::Error::from_raw_os_error(libc::EPERM));}
            let mut limits=libc::rlimit{rlim_cur:0,rlim_max:0};
            if libc::getrlimit(libc::RLIMIT_NOFILE,&mut limits)!=0{return Err(io::Error::last_os_error());}
            if !(64..=FD_LIMIT as libc::rlim_t).contains(&limits.rlim_max){return Err(io::Error::from_raw_os_error(libc::EPERM));}
            for fd in 3..FD_LIMIT{
                let flags=libc::fcntl(fd,libc::F_GETFD);
                if flags<0{
                    let error=io::Error::last_os_error();
                    if error.raw_os_error()==Some(libc::EBADF){continue;}
                    return Err(error);
                }
                if flags&libc::FD_CLOEXEC==0&&libc::fcntl(fd,libc::F_SETFD,flags|libc::FD_CLOEXEC)<0{
                    return Err(io::Error::last_os_error());
                }
            }
            Ok(())
        });}
    }

    #[cfg(test)]
    mod tests{
        use super::*;
        use std::{fs::File,io::{Read,Write},os::fd::{AsRawFd,FromRawFd},process::Stdio};
        fn command(mode:&str)->Command{
            let mut command=Command::new(std::env::current_exe().unwrap());
            command.args(["child_process::confined::tests::child_process_inheritance_fixture","--exact","--ignored","--nocapture"])
                .env_clear().env("PATH","/usr/bin:/bin").env("MILVAGO_CHILD_FIXTURE",mode)
                .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null());command
        }
        fn launch(mut command:Command,sealed:bool)->std::process::Output{
            if sealed{seal(&mut command,unsafe{libc::getuid()});}
            command.spawn().unwrap().wait_with_output().unwrap()
        }
        #[test]
        #[ignore]
        fn child_process_inheritance_fixture(){
            match std::env::var("MILVAGO_CHILD_FIXTURE").unwrap().as_str(){
                #[cfg(not(target_os="macos"))]
                "limit-normal"=>{
                    let before=limits().unwrap();assert!(before.rlim_max>FD_LIMIT as libc::rlim_t);
                    policy().unwrap();let after=limits().unwrap();
                    assert_eq!(after.rlim_max,FD_LIMIT as libc::rlim_t);
                    assert_eq!(after.rlim_cur,before.rlim_cur.min(after.rlim_max));
                    assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&before)},-1);
                    assert_eq!(io::Error::last_os_error().raw_os_error(),Some(libc::EPERM));
                    policy().unwrap();assert_eq!(limits().unwrap().rlim_max,after.rlim_max);
                    println!("local_limit_lowered_and_irreversible=true");
                },
                #[cfg(not(target_os="macos"))]
                "limit-high"=>{
                    let before=limits().unwrap();
                    assert!(before.rlim_max>FD_LIMIT as libc::rlim_t);
                    // CI may inherit a soft limit below the descriptor being tested.
                    // Raise it only while creating the fixture, preserving the hard limit.
                    let required=FD_LIMIT as libc::rlim_t+1;
                    if before.rlim_cur<required{
                        let setup=libc::rlimit{rlim_cur:required,rlim_max:before.rlim_max};
                        assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&setup)},0);
                    }
                    let source=File::open("/dev/null").unwrap();
                    let raw=unsafe{libc::fcntl(source.as_raw_fd(),libc::F_DUPFD,FD_LIMIT)};assert!(raw>=FD_LIMIT);
                    let high=unsafe{File::from_raw_fd(raw)};
                    if before.rlim_cur<required{
                        assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&before)},0);
                    }
                    assert_eq!(policy().err().unwrap().kind(),io::ErrorKind::PermissionDenied);
                    assert_eq!(limits().unwrap().rlim_max,FD_LIMIT as libc::rlim_t);
                    assert!(unsafe{libc::fcntl(high.as_raw_fd(),libc::F_GETFD)}>=0);
                    drop(high);
                    assert_eq!(policy().err().unwrap().kind(),io::ErrorKind::PermissionDenied);
                    println!("high_descriptor_preserved_and_failure_latched=true");
                },
                #[cfg(not(target_os="macos"))]
                "limit-finite"=>{
                    let wanted=libc::rlimit{rlim_cur:64,rlim_max:128};
                    assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&wanted)},0);
                    policy().unwrap();let after=limits().unwrap();
                    assert_eq!((after.rlim_cur,after.rlim_max),(64,128));
                    policy().unwrap();println!("finite_lower_limits_preserved=true");
                },
                #[cfg(not(target_os="macos"))]
                "limit-low"=>{
                    let low=libc::rlimit{rlim_cur:63,rlim_max:256};
                    assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&low)},0);
                    assert_eq!(policy().err().unwrap().kind(),io::ErrorKind::PermissionDenied);
                    let after=limits().unwrap();assert_eq!((after.rlim_cur,after.rlim_max),(63,256));
                    let repaired=libc::rlimit{rlim_cur:64,rlim_max:256};
                    assert_eq!(unsafe{libc::setrlimit(libc::RLIMIT_NOFILE,&repaired)},0);
                    assert_eq!(policy().err().unwrap().kind(),io::ErrorKind::PermissionDenied);
                    println!("unusable_limit_refused_without_automatic_retry=true");
                },
                "descriptor"=>{
                    let fd:i32=std::env::var("MILVAGO_CHILD_FD").unwrap().parse().unwrap();
                    let mut info=unsafe{std::mem::zeroed::<libc::stat>()};
                    let expected_inode:u64=std::env::var("MILVAGO_CHILD_INODE").unwrap().parse().unwrap();
                    let inherited=unsafe{libc::fstat(fd,&mut info)}==0&&info.st_ino as u64==expected_inode;
                    println!("descriptor_inherited={inherited}");
                },
                "stdio"=>{let mut text=String::new();std::io::stdin().read_to_string(&mut text).unwrap();println!("stdio={text}");},
                "group"=>println!("own_group={}",unsafe{libc::getpgrp()}==std::process::id() as i32),
                _=>panic!("unexpected fixture mode"),
            }
        }
        #[cfg(target_os="macos")]
        #[test]
        fn child_startup_refuses_an_already_multithreaded_process(){
            let (send,recv)=std::sync::mpsc::channel::<()>();
            let worker=std::thread::spawn(move||recv.recv().unwrap());
            let error=startup_identity().unwrap_err().kind();
            send.send(()).unwrap();
            worker.join().unwrap();
            assert_eq!(error,io::ErrorKind::PermissionDenied);
        }
        #[test]
        fn child_process_rejects_root_mixed_and_invalid_service_identities(){
            assert_eq!(identity(501,501).unwrap(),501);
            for(real,effective)in[(0,0),(0,501),(501,0),(501,502),(u32::MAX,u32::MAX)]{assert!(identity(real,effective).is_err());}
        }
        #[test]
        fn child_process_requires_a_finite_bounded_hard_descriptor_limit(){
            for hard in [64,256,FD_LIMIT as libc::rlim_t]{assert!(bound(hard).is_ok());}
            for hard in [0,3,63,FD_LIMIT as libc::rlim_t+1,libc::RLIM_INFINITY]{assert!(bound(hard).is_err());}
        }
        #[test]
        fn child_process_startup_requires_one_thread_and_no_saved_privilege(){
            assert_eq!(startup_observation(123,123,501,501,501,1).unwrap(),501);
            for(pid,observed,real,effective,saved,threads)in[
                (0,0,501,501,501,1),(123,124,501,501,501,1),
                (123,123,0,0,0,1),(123,123,501,0,0,1),
                (123,123,501,501,0,1),(123,123,501,501,502,1),
                (123,123,501,501,501,-1),(123,123,501,501,501,0),
                (123,123,501,501,501,2),(123,123,501,501,501,i32::MAX),
            ]{assert!(startup_observation(pid,observed,real,effective,saved,threads).is_err());}
        }
        #[test]
        fn child_process_limit_plan_only_lowers_usable_limits(){
            let values=[0,1,63,64,128,256,FD_LIMIT as libc::rlim_t,FD_LIMIT as libc::rlim_t+1,libc::RLIM_INFINITY];
            for soft in values{for hard in values{
                let result=limit_plan(libc::rlimit{rlim_cur:soft,rlim_max:hard});
                if soft<64||soft>hard||hard<64{assert!(result.is_err());continue;}
                let after=result.unwrap();assert!(after.rlim_cur<=soft&&after.rlim_max<=hard);
                assert!((64..=FD_LIMIT as libc::rlim_t).contains(&after.rlim_max));
                assert!(after.rlim_cur>=64&&after.rlim_cur<=after.rlim_max);
                assert_eq!(after.rlim_max,hard.min(FD_LIMIT as libc::rlim_t));
                assert_eq!(after.rlim_cur,soft.min(after.rlim_max));
            }}
        }
        // Darwin requires policy initialization before libtest starts threads.
        // tests/child_startup.rs exercises these cases via the production spawn path.
        #[cfg(not(target_os="macos"))]
        fn limit_fixture(mode:&str,marker:&str){
            let before=limits().unwrap();let result=launch(command(mode),false);
            assert!(result.status.success(),"{}",String::from_utf8_lossy(&result.stdout));
            assert!(String::from_utf8(result.stdout).unwrap().contains(marker));
            let after=limits().unwrap();
            assert_eq!((before.rlim_cur,before.rlim_max),(after.rlim_cur,after.rlim_max));
        }
        #[cfg(not(target_os="macos"))]
        #[test]
        fn child_limit_reduction_is_process_local_and_irreversible(){
            limit_fixture("limit-normal","local_limit_lowered_and_irreversible=true");
        }
        #[cfg(not(target_os="macos"))]
        #[test]
        fn child_limit_inherited_high_descriptor_is_not_closed_or_retried(){
            limit_fixture("limit-high","high_descriptor_preserved_and_failure_latched=true");
        }
        #[cfg(not(target_os="macos"))]
        #[test]
        fn child_limit_keeps_existing_lower_finite_limits(){
            limit_fixture("limit-finite","finite_lower_limits_preserved=true");
        }
        #[cfg(not(target_os="macos"))]
        #[test]
        fn child_limit_refuses_too_low_soft_limit_and_latches_failure(){
            limit_fixture("limit-low","unusable_limit_refused_without_automatic_retry=true");
        }
        #[test]
        fn child_process_refuses_high_inherited_descriptors_and_ambiguous_entries(){
            let names=|values:&[&str]|values.iter().map(|value|Ok(std::ffi::OsString::from(value))).collect::<Vec<_>>().into_iter();
            assert!(descriptors(names(&["0","1","2","16383"])).is_ok());
            for value in ["16384","4294967295","-1","+1","01","","image","1.0"]{assert!(descriptors(names(&[value])).is_err());}
            assert!(descriptors(std::iter::repeat_with(||Ok("3".into())).take(FD_LIMIT as usize+1)).is_err());
            assert!(descriptors(std::iter::once(Err(io::ErrorKind::PermissionDenied.into()))).is_err());
        }
        #[test]
        fn child_process_seal_closes_an_inheritable_descriptor_only_in_the_exec_child(){
            use std::os::unix::fs::MetadataExt;
            let directory=tempfile::tempdir().unwrap();let path=directory.path().join("private-channel-fixture");
            std::fs::write(&path,b"synthetic").unwrap();let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            let raw=unsafe{libc::open(name.as_ptr(),libc::O_RDONLY)};assert!(raw>=3);
            let file=unsafe{File::from_raw_fd(raw)};let inode=file.metadata().unwrap().ino();
            assert_eq!(unsafe{libc::fcntl(raw,libc::F_GETFD)}&libc::FD_CLOEXEC,0);
            let fixture=||{let mut command=command("descriptor");command.env("MILVAGO_CHILD_FD",raw.to_string()).env("MILVAGO_CHILD_INODE",inode.to_string());command};
            let control=launch(fixture(),false);assert!(control.status.success());assert!(String::from_utf8(control.stdout).unwrap().contains("descriptor_inherited=true"));
            let result=launch(fixture(),true);assert!(result.status.success());assert!(String::from_utf8(result.stdout).unwrap().contains("descriptor_inherited=false"));
            assert_eq!(unsafe{libc::fcntl(file.as_raw_fd(),libc::F_GETFD)}&libc::FD_CLOEXEC,0);
            let mut contents=String::new();(&file).read_to_string(&mut contents).unwrap();assert_eq!(contents,"synthetic");
        }
        #[test]
        fn child_process_seal_preserves_the_exec_error_pipe(){
            let mut command=Command::new("/nonexistent/milvago-synthetic-command");
            command.env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
            seal(&mut command,unsafe{libc::getuid()});
            assert_eq!(command.spawn().err().unwrap().kind(),io::ErrorKind::NotFound);
        }
        #[test]
        fn child_process_seal_preserves_explicit_piped_standard_streams(){
            let mut command=command("stdio");command.stdin(Stdio::piped());seal(&mut command,unsafe{libc::getuid()});
            let mut child=command.spawn().unwrap();child.stdin.take().unwrap().write_all(b"synthetic stdio").unwrap();
            let result=child.wait_with_output().unwrap();assert!(result.status.success());assert!(String::from_utf8(result.stdout).unwrap().contains("stdio=synthetic stdio"));
        }
        #[test]
        fn child_process_seal_preserves_the_requested_process_group(){
            let mut command=command("group");command.process_group(0);let result=launch(command,true);
            assert!(result.status.success());assert!(String::from_utf8(result.stdout).unwrap().contains("own_group=true"));
        }
        #[test]
        fn child_process_seal_runs_after_an_earlier_callback_opens_a_descriptor(){
            let directory=tempfile::tempdir().unwrap();let path=directory.path().join("late-descriptor");
            std::fs::write(&path,b"synthetic").unwrap();use std::os::unix::fs::MetadataExt;let inode=std::fs::metadata(&path).unwrap().ino();
            let name=std::ffi::CString::new(path.as_os_str().as_encoded_bytes()).unwrap();
            let fixture=||{
                let mut command=command("descriptor");let name=name.clone();
                command.env("MILVAGO_CHILD_FD","32").env("MILVAGO_CHILD_INODE",inode.to_string());
                unsafe{command.pre_exec(move||{let raw=libc::open(name.as_ptr(),libc::O_RDONLY);if raw<0{return Err(io::Error::last_os_error());}
                    if libc::dup2(raw,32)<0{return Err(io::Error::last_os_error());}if raw!=32{libc::close(raw);}Ok(())});}
                command
            };
            let control=launch(fixture(),false);assert!(control.status.success());assert!(String::from_utf8(control.stdout).unwrap().contains("descriptor_inherited=true"));
            let result=launch(fixture(),true);assert!(result.status.success());assert!(String::from_utf8(result.stdout).unwrap().contains("descriptor_inherited=false"));
        }
        #[test]
        fn child_process_seal_refuses_an_identity_changed_before_exec(){
            let mut command=command("stdio");let wrong=unsafe{libc::getuid()}.checked_add(1).unwrap();seal(&mut command,wrong);
            assert_eq!(command.spawn().err().unwrap().kind(),io::ErrorKind::PermissionDenied);
        }
        #[test]
        fn child_process_seal_checks_limits_after_earlier_callbacks(){
            let mut command=command("stdio");
            unsafe{command.pre_exec(||{let limits=libc::rlimit{rlim_cur:32,rlim_max:32};
                if libc::setrlimit(libc::RLIMIT_NOFILE,&limits)!=0{return Err(io::Error::last_os_error());}Ok(())});}
            seal(&mut command,unsafe{libc::getuid()});
            assert_eq!(command.spawn().err().unwrap().kind(),io::ErrorKind::PermissionDenied);
        }

    }
}
