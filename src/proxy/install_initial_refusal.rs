//! The initial check runs inside the supervised process. Reporting a second
//! observation after it exits can describe a different Keychain state.
use std::process::ExitStatus;

type Failure = Box<dyn std::error::Error + Send + Sync>;

// Private failure codes for the complete installer only. No path, input,
// platform error text or key material crosses the process boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
enum Refusal {
    Status = 81,
    Locked = 82,
    Read = 83,
    Write = 84,
    Unavailable = 85,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Status => "initial device keychain status check failed",
            Self::Locked => "initial device keychain is locked",
            Self::Read => "initial device keychain read permission missing",
            Self::Write => "initial device keychain write permission missing",
            Self::Unavailable => "initial device keychain check unavailable",
        })
    }
}
impl std::error::Error for Refusal {}

pub(in crate::proxy) fn classify(error: Failure) -> Failure {
    #[cfg(feature = "hybrid-channel")]
    if let Some(reason) = error.downcast_ref::<crate::hybrid::KeychainFailure>() {
        use crate::hybrid::KeychainFailure;
        return Box::new(match reason {
            KeychainFailure::StatusCheck => Refusal::Status,
            KeychainFailure::Locked => Refusal::Locked,
            KeychainFailure::Unreadable => Refusal::Read,
            KeychainFailure::ReadOnly => Refusal::Write,
        });
    }
    drop(error);
    Box::new(Refusal::Unavailable)
}

pub(in crate::proxy) fn redact(error: Failure, denied: fn() -> Failure) -> Failure {
    if error.is::<Refusal>() { error } else { denied() }
}

pub(super) fn exit_code(error: &Failure) -> Option<i32> {
    error.downcast_ref::<Refusal>().map(|r| *r as i32)
}

pub(super) fn check(status: ExitStatus, refused: &'static str) -> crate::Result<()> {
    let reason = match status.code() {
        Some(0) => return Ok(()),
        Some(81) => Refusal::Status,
        Some(82) => Refusal::Locked,
        Some(83) => Refusal::Read,
        Some(84) => Refusal::Write,
        Some(85) => Refusal::Unavailable,
        _ => return Err(refused.into()),
    };
    Err(format!("{reason}. {refused}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::process::ExitStatusExt;

    #[test]
    fn initial_refusal_only_accepts_fixed_worker_codes() {
        for code in 0..=255 {
            let result = check(ExitStatus::from_raw(code << 8), "denied");
            if code == 0 {
                assert!(result.is_ok());
                continue;
            }
            let message = result.unwrap_err().to_string();
            assert!(message.ends_with("denied"));
            assert_eq!(message != "denied", (81..=85).contains(&code));
        }
        for signal in [libc::SIGKILL, libc::SIGABRT, libc::SIGALRM] {
            assert_eq!(check(ExitStatus::from_raw(signal), "denied").unwrap_err().to_string(), "denied");
        }
    }

    #[test]
    fn initial_refusal_never_interprets_or_echoes_untrusted_error_text() {
        let spoof = "initial device keychain is locked\nsecret";
        let other = redact(spoof.into(), || "denied".into());
        assert_eq!(other.to_string(), "denied");
        assert_eq!(exit_code(&other), None);
        let reason = redact(classify(spoof.into()), || "denied".into());
        assert_eq!(exit_code(&reason), Some(85));
        assert_eq!(reason.to_string(), "initial device keychain check unavailable");
    }

    #[test]
    #[cfg(feature = "hybrid-channel")]
    fn initial_refusal_round_trips_the_original_status() {
        use crate::hybrid::KeychainFailure::*;
        for (reason, code) in [(StatusCheck, 81), (Locked, 82), (Unreadable, 83), (ReadOnly, 84)] {
            let failure = classify(Box::new(reason));
            assert_eq!(exit_code(&failure), Some(code));
            let message = check(ExitStatus::from_raw(code << 8), "denied").unwrap_err();
            assert_eq!(message.to_string(), format!("{failure}. denied"));
        }
    }
}
