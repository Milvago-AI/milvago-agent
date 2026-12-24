//! Non-consuming observation of a child whose PID is retained until cleanup.
//! A Darwin waitid result can describe a stop, even when waiting for exit.
//! The PID by itself therefore never authorizes blocking wait or slot release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Event {
    Quiet,
    Nonterminal,
    Exited,
}

fn classify(pid: libc::pid_t, observed: libc::pid_t, signal: i32, code: i32) -> Option<Event> {
    if pid <= 1 {
        return None;
    }
    if (observed, signal, code) == (0, 0, 0) {
        return Some(Event::Quiet);
    }
    if observed != pid || signal != libc::SIGCHLD {
        return None;
    }
    match code {
        libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED => Some(Event::Exited),
        libc::CLD_STOPPED | libc::CLD_TRAPPED | libc::CLD_CONTINUED => Some(Event::Nonterminal),
        _ => None,
    }
}

pub(super) fn observe(pid: libc::pid_t) -> Option<Event> {
    if pid <= 1 {
        return None;
    }
    loop {
        // SAFETY: Darwin's siginfo_t consists of zero-initializable fields.
        // Reinitialize on every attempt since WNOHANG may leave it untouched.
        let mut info = unsafe { std::mem::zeroed::<libc::siginfo_t>() };
        let flags = libc::WEXITED | libc::WSTOPPED | libc::WNOHANG | libc::WNOWAIT;
        // SAFETY: info is writable and the selector names a single retained child.
        if unsafe { libc::waitid(libc::P_PID, pid as u32, &mut info, flags) } == 0 {
            return classify(pid, info.si_pid, info.si_signo, info.si_code);
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::Interrupted {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    #[test]
    fn only_a_terminal_event_from_the_exact_child_proves_exit() {
        assert_eq!(classify(41, 0, 0, 0), Some(Event::Quiet));
        for code in [libc::CLD_EXITED, libc::CLD_KILLED, libc::CLD_DUMPED] {
            assert_eq!(classify(41, 41, libc::SIGCHLD, code), Some(Event::Exited));
        }
        for code in [libc::CLD_STOPPED, libc::CLD_TRAPPED, libc::CLD_CONTINUED] {
            assert_eq!(
                classify(41, 41, libc::SIGCHLD, code),
                Some(Event::Nonterminal)
            );
        }
        for (requested, actual, signal, code) in [
            (-1, -1, libc::SIGCHLD, libc::CLD_EXITED),
            (0, 0, 0, 0),
            (1, 1, libc::SIGCHLD, libc::CLD_EXITED),
            (41, 0, libc::SIGCHLD, libc::CLD_EXITED),
            (41, 42, libc::SIGCHLD, libc::CLD_EXITED),
            (41, 41, libc::SIGTERM, libc::CLD_EXITED),
            (41, 41, libc::SIGCHLD, 0),
            (41, 41, libc::SIGCHLD, -1),
            (41, 41, libc::SIGCHLD, 999),
        ] {
            assert_eq!(classify(requested, actual, signal, code), None);
        }
    }

    #[test]
    fn stopped_child_remains_owned_until_its_actual_exit() {
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let pid = child.id() as libc::pid_t;
        let before = observe(pid);
        // SAFETY: the freshly spawned child is still owned and not reaped.
        let stopped = pid > 1 && unsafe { libc::kill(pid, libc::SIGSTOP) } == 0;
        let until = Instant::now() + Duration::from_secs(2);
        let state = loop {
            let state = observe(pid);
            if state != Some(Event::Quiet) || Instant::now() >= until {
                break state;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        let again = observe(pid);
        child.kill().unwrap();
        let status = child.wait().unwrap();
        assert!(stopped && !status.success());
        assert_eq!(before, Some(Event::Quiet));
        assert_eq!(state, Some(Event::Nonterminal));
        assert_eq!(again, state);
    }
}
