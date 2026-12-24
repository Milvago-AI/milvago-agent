//! Administrative certificate commands use the same local identity as the service.
//! Dispatch before opening a Store: enrollment and activation take their own locks.
use super::{
    Result, finish_recovery, request_recovery, resume_activation, rotate_policy_keys,
    stage_renewal, upgrade,
};
use std::io::{Read, Write};
use std::path::Path;

pub fn run_maintenance(args: &[String]) -> Result<bool> {
    dispatch(args, std::io::stdin(), std::io::stdout())
}

fn dispatch(args: &[String], input: impl Read, mut output: impl Write) -> Result<bool> {
    let Some(op) = args.first().map(String::as_str) else {
        return Ok(false);
    };
    let expected = match op {
        #[cfg(all(target_os = "macos", feature = "portable-proxy"))]
        "export-macos-browser-pin" => 2,
        "rotate-policy-keys" | "rotate-server-root" => 4,
        "request-recovery"
        | "discard-recovery-request"
        | "finish-recovery"
        | "upgrade-channel"
        | "renew-certificate" => 2,
        _ => return Ok(false),
    };
    if args.len() != expected || args[1..].iter().any(|arg| arg.is_empty()) {
        return Err("invalid certificate command arguments".into());
    }
    let home = Path::new(&args[1]);
    match op {
        #[cfg(all(target_os = "macos", feature = "portable-proxy"))]
        "export-macos-browser-pin" => {
            let public = crate::browser_broker::macos::export_installed(home)
                .map_err(|_| "managed browser identity unavailable")?;
            output.write_all(&public)?;
        }
        "request-recovery" => output.write_all(&request_recovery(home)?)?,
        "discard-recovery-request" => super::recovery::discard_request(home)?,
        "finish-recovery" => {
            let mut response = Vec::new();
            input.take(32769).read_to_end(&mut response)?;
            finish_recovery(home, &response)?;
        }
        "rotate-server-root" => {
            let mut der = Vec::new();
            input.take(16385).read_to_end(&mut der)?;
            super::rotate_server_root(home, &args[2], &args[3], &der)?;
        }
        "rotate-policy-keys" => rotate_policy_keys(home, &args[2], &args[3])?,
        "upgrade-channel" => upgrade(home)?,
        "renew-certificate" => {
            stage_renewal(home)?;
            resume_activation(home)?;
        }
        _ => unreachable!(),
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unrelated_operations_do_not_consume_input() {
        for op in [
            "sync",
            "service",
            "watch",
            "enroll",
            "finish-recovery-extra",
        ] {
            let mut input = &b"untouched"[..];
            let mut output = Vec::new();
            assert!(!dispatch(&[op.into()], &mut input, &mut output).unwrap());
            assert_eq!(input, b"untouched");
            assert!(output.is_empty());
        }
    }

    #[cfg(all(target_os = "macos", feature = "portable-proxy"))]
    #[test]
    fn managed_browser_export_rejects_other_directories_without_io() {
        let dir = tempfile::tempdir().unwrap();
        let other = dir.path().join("uninstalled");
        for tail in [vec![], vec![other.to_str().unwrap()], vec![""], vec!["one", "two"]] {
            let mut args = vec!["export-macos-browser-pin".into()];
            args.extend(tail.into_iter().map(String::from));
            let mut input = &b"untouched"[..];
            let mut output = Vec::new();
            assert!(dispatch(&args, &mut input, &mut output).is_err());
            assert_eq!(input, b"untouched");
            assert!(output.is_empty());
            assert!(!other.exists());
        }
    }

    #[test]
    fn invalid_arguments_are_rejected_before_io() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("unused").to_str().unwrap().to_string();
        for op in [
            "request-recovery",
            "discard-recovery-request",
            "finish-recovery",
            "upgrade-channel",
            "renew-certificate",
            "rotate-policy-keys",
            "rotate-server-root",
        ] {
            for tail in [vec![], vec![""], vec![home.as_str(), "extra"]] {
                let mut args = vec![op.to_string()];
                args.extend(tail.into_iter().map(String::from));
                let mut input = &b"untouched"[..];
                let mut output = Vec::new();
                assert_eq!(
                    dispatch(&args, &mut input, &mut output)
                        .unwrap_err()
                        .to_string(),
                    "invalid certificate command arguments"
                );
                assert_eq!(input, b"untouched");
                assert!(output.is_empty());
            }
        }
        assert!(!Path::new(&home).exists());
    }

    #[test]
    fn server_rotation_rejects_bad_input_without_creating_state() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("unused");
        let args = [
            "rotate-server-root".into(),
            home.to_str().unwrap().to_string(),
            "a".repeat(96),
            "b".repeat(96),
        ];
        for size in [0, 3, 16384, 16385, 65536] {
            let data = vec![0x89; size];
            let mut input = data.as_slice();
            assert!(dispatch(&args, &mut input, Vec::new()).is_err());
            assert_eq!(input.len(), size.saturating_sub(16385));
            assert!(!home.exists());
        }
    }

    #[test]
    fn recovery_reads_only_the_bounded_response_before_opening_state() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().join("unused");
        let args = ["finish-recovery".into(), home.to_str().unwrap().to_string()];
        let data = vec![0x89; 65536];
        for size in [0, 3, 32768, 32769, 65536] {
            let mut input = &data[..size];
            let mut output = Vec::new();
            assert!(dispatch(&args, &mut input, &mut output).is_err());
            assert_eq!(input.len(), size.saturating_sub(32769));
            assert!(output.is_empty());
            assert!(!home.exists());
        }
    }
}
