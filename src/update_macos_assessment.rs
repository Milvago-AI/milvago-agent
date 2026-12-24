//! Apple Installer identity and Gatekeeper assessment on the private staged package.
#[cfg(target_os = "macos")]
use super::{Path, Result};

#[cfg(target_os = "macos")]
pub(super) fn installed_team() -> Result<&'static str> {
    #[cfg(feature = "portable-proxy")]
    return crate::proxy::update_installer_team();
    #[cfg(not(feature = "portable-proxy"))]
    Err("the installed macOS release identity is unavailable".into())
}

fn developer_id(report: &str, team: &str) -> bool {
    if team.len() != 10
        || !team
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
    {
        return false;
    }
    let mut chain = report
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != "Certificate Chain:");
    chain.next();
    let Some(leaf) = chain
        .next()
        .and_then(|line| line.strip_prefix("1. Developer ID Installer: "))
    else {
        return false;
    };
    let suffix = format!(" ({team})");
    leaf.strip_suffix(&suffix)
        .is_some_and(|name| !name.trim().is_empty())
}

#[cfg(target_os = "macos")]
fn assessment_output(program: &str, args: &[&str], path: &Path, stderr: bool) -> Result<String> {
    use std::{
        io::Read,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let mut command = Command::new(program);
    command
        .args(args)
        .arg(path)
        .current_dir("/")
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(if stderr {
            Stdio::null()
        } else {
            Stdio::piped()
        })
        .stderr(if stderr {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = crate::child_process::spawn(command)?;
    let end = Instant::now() + Duration::from_secs(30);
    // The system tools normally return a few lines. A child stuck on a full pipe
    // is killed at the same deadline as any other unresponsive assessment.
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < end => std::thread::sleep(Duration::from_millis(20)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("Apple package assessment timed out or stopped".into());
            }
        }
    };
    if !status.success() {
        return Err("Apple package assessment refused".into());
    }
    use std::os::fd::AsRawFd;
    fn bounded<R: Read + AsRawFd>(pipe: R) -> Result<String> {
        // A descendant could retain the pipe after its parent exits.
        let fd = pipe.as_raw_fd();
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        let mut output = Vec::new();
        pipe.take(16385).read_to_end(&mut output)?;
        if output.len() > 16384 {
            return Err("oversized Apple package assessment".into());
        }
        Ok(String::from_utf8(output)?)
    }
    if stderr {
        bounded(child.stderr.take().ok_or("missing assessment output")?)
    } else {
        bounded(child.stdout.take().ok_or("missing assessment output")?)
    }
}

#[cfg(target_os = "macos")]
pub(super) fn assess(path: &Path) -> Result<()> {
    let team = installed_team()?;
    let chain = assessment_output("/usr/sbin/pkgutil", &["--check-signature"], path, false)?;
    verify_apple_assessment(team, &chain, || assessment_output(
        "/usr/sbin/spctl", &["--assess", "--type", "install", "--verbose=4"], path, true))
}

#[cfg(target_os = "macos")]
pub(crate) fn verify_apple_assessment(team: &str, chain: &str, assessment: impl FnOnce() -> Result<String>) -> Result<()> {
    if !developer_id(chain, team) {
        return Err("unexpected Developer ID Installer".into());
    }
    let result = assessment()?;
    if !result
        .lines()
        .any(|line| line == "source=Notarized Developer ID")
    {
        return Err("notarized Developer ID required".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::developer_id;
    #[test]
    fn only_the_leaf_installer_certificate_can_identify_the_team() {
        let team = "AB1234CDEF";
        let good = " Certificate Chain:\n    1. Developer ID Installer: Fixture (AB1234CDEF)\n    2. Apple CA";
        assert!(developer_id(good, team));
        for bad in [
            good.replace("Installer", "Application"),
            good.replace("AB1234CDEF)", "AB1234CDEF) (WRONGTEAM1)"),
            good.replace("1. ", "2. "),
            good.replace("Certificate Chain:", "Status:"),
            good.replace("Fixture ", ""),
        ] {
            assert!(!developer_id(&bad, team));
        }
        assert!(!developer_id(good, ""));
    }
}
