//! Darwin must inspect the process before any worker starts. libtest itself
//! starts a worker even with --test-threads=1, so this target owns main.
#[cfg(target_os = "macos")]
mod mac {
    use milvago_browser_agent::child_process;
    use std::fs::File;
    use std::io;
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::process::{Command, Stdio};

    const LIMIT: u64 = 16384;
    const CASES: [&str; 5] = [
        "child_limit_reduction_is_process_local_and_irreversible",
        "child_limit_inherited_high_descriptor_is_not_closed_or_retried",
        "child_limit_keeps_existing_lower_finite_limits",
        "child_limit_refuses_too_low_soft_limit_and_latches_failure",
        "child_limit_rejects_late_start_even_after_worker_exits",
    ];

    fn limits() -> (u64, u64) {
        let mut r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: r is writable for the duration of getrlimit.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut r) }, 0);
        (r.rlim_cur, r.rlim_max)
    }

    fn set(soft: u64, hard: u64) -> io::Result<()> {
        let r = libc::rlimit {
            rlim_cur: soft,
            rlim_max: hard,
        };
        // SAFETY: only this disposable process's file limits are affected.
        if unsafe { libc::setrlimit(libc::RLIMIT_NOFILE, &r) } != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn launch() -> io::Result<()> {
        let mut cmd = Command::new("/usr/bin/true");
        cmd.env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = child_process::spawn(cmd)?;
        assert!(child.wait().unwrap().success());
        Ok(())
    }

    fn refused() {
        assert_eq!(
            launch().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
    }

    fn run(index: usize) {
        let (soft, hard) = limits();
        match index {
            0 => {
                assert!(hard > LIMIT);
                launch().unwrap();
                assert_eq!(limits(), (soft.min(LIMIT), LIMIT));
                assert_eq!(
                    set(soft, hard).unwrap_err().raw_os_error(),
                    Some(libc::EPERM)
                );
                launch().unwrap();
                assert_eq!(limits(), (soft.min(LIMIT), LIMIT));
            }
            1 => {
                assert!(hard > LIMIT);
                set(LIMIT + 1, hard).unwrap();
                let source = File::open("/dev/null").unwrap();
                // SAFETY: source stays live, and F_DUPFD returns a new descriptor.
                let fd = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_DUPFD, LIMIT as i32) };
                assert!(fd >= LIMIT as i32);
                // SAFETY: this is the only owner of the duplicate.
                let high = unsafe { File::from_raw_fd(fd) };
                refused();
                assert_eq!(limits(), (LIMIT, LIMIT));
                assert!(high.metadata().is_ok());
                drop(high);
                refused();
            }
            2 => {
                set(64, 128).unwrap();
                launch().unwrap();
                assert_eq!(limits(), (64, 128));
                launch().unwrap();
            }
            3 => {
                set(63, 256).unwrap();
                refused();
                assert_eq!(limits(), (63, 256));
                set(64, 256).unwrap();
                refused();
            }
            4 => {
                let (send, receive) = std::sync::mpsc::channel::<()>();
                let worker = std::thread::spawn(move || receive.recv().unwrap());
                refused();
                send.send(()).unwrap();
                worker.join().unwrap();
                refused();
                assert_eq!(limits(), (soft, hard));
            }
            _ => unreachable!(),
        }
    }

    pub fn main() {
        let args: Vec<_> = std::env::args().skip(1).collect();
        if let [flag, name] = args.as_slice() {
            if flag == "--child-case" {
                run(CASES
                    .iter()
                    .position(|v| v == name)
                    .expect("unknown child case"));
                println!("verified {name}");
                return;
            }
        }
        if args.iter().any(|arg| arg == "--ignored") {
            return;
        }
        let list = args.iter().any(|arg| arg == "--list");
        let exact = args.iter().any(|arg| arg == "--exact");
        let mut filters = Vec::new();
        let mut skips = Vec::new();
        let mut options = args.iter().map(String::as_str);
        while let Some(arg) = options.next() {
            match arg {
                "--skip" => skips.push(options.next().expect("missing skip filter")),
                "--test-threads" | "--format" | "--color" => {
                    options.next().expect("missing option value");
                }
                v if v.starts_with("--skip=") => skips.push(&v[7..]),
                v if !v.starts_with('-') => filters.push(v),
                _ => {}
            }
        }
        let before = limits();
        for name in CASES {
            let matches = |v: &&str| if exact { name == *v } else { name.contains(*v) };
            if (!filters.is_empty() && !filters.iter().any(matches)) || skips.iter().any(matches) {
                continue;
            }
            if list {
                println!("{name}: test");
                continue;
            }
            let result = Command::new(std::env::current_exe().unwrap())
                .args(["--child-case", name])
                .env_clear()
                .stdin(Stdio::null())
                .output()
                .unwrap();
            assert!(
                result.status.success(),
                "{name}: {}",
                String::from_utf8_lossy(&result.stderr)
            );
            assert_eq!(result.stdout, format!("verified {name}\n").as_bytes());
            assert_eq!(limits(), before);
            println!("test {name} ... ok");
        }
    }
}

fn main() {
    #[cfg(target_os = "macos")]
    mac::main();
}
