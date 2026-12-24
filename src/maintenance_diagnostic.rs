//! Only fixed labels and numeric codes may cross into the macOS unified log.
use std::{error::Error, ffi::CStr, io};

#[derive(Debug, PartialEq)]
pub(crate) struct Reason(pub &'static CStr, pub i32);

pub(crate) fn reason(mut error: &(dyn Error + 'static)) -> Reason {
    let mut fallback = Reason(c"check_failed", 0);
    // Wrappers can attach URLs, paths and credentials. Never format any error.
    for _ in 0..16 {
        if let Some(io) = error.downcast_ref::<io::Error>() {
            if let Some(code) = io.raw_os_error() {
                return Reason(c"errno", code);
            }
            if let Some(inner) = io.get_ref() {
                error = inner;
                continue;
            }
        }
        if let Some(tls) = error.downcast_ref::<rustls::Error>() {
            return match tls {
                rustls::Error::InvalidCertificate(rustls::CertificateError::UnknownIssuer) => {
                    Reason(c"tls_unknown_issuer", 0)
                }
                rustls::Error::InvalidCertificate(_) => Reason(c"tls_certificate", 0),
                _ => Reason(c"tls", 0),
            };
        }
        if let Some(http) = error.downcast_ref::<reqwest::Error>() {
            if let Some(status) = http.status() {
                return Reason(c"http_status", i32::from(status.as_u16()));
            }
            fallback = if http.is_timeout() {
                Reason(c"timeout", 0)
            } else if http.is_connect() {
                Reason(c"connect", 0)
            } else {
                Reason(c"http", 0)
            };
        }
        match error.source() {
            Some(source) => error = source,
            None => break,
        }
    }
    fallback
}

pub(crate) fn record(stage: &'static CStr, Reason(kind, code): Reason) {
    #[cfg(target_os = "macos")]
    {
        unsafe extern "C" {
            fn milvago_log_maintenance_error(
                stage: *const std::ffi::c_char,
                kind: *const std::ffi::c_char,
                code: i32,
            );
        }
        // Both labels are NUL-terminated static literals owned by this crate.
        unsafe { milvago_log_maintenance_error(stage.as_ptr(), kind.as_ptr(), code) };
    }
    #[cfg(not(target_os = "macos"))]
    let _ = (stage, kind, code);
}

pub(crate) fn check<T>(stage: &'static CStr, result: crate::Result<T>) -> crate::Result<T> {
    result.inspect_err(|error| record(stage, reason(error.as_ref())))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn maintenance_error_keeps_errno_and_never_formats_context() {
        let inner = io::Error::from_raw_os_error(libc::EACCES);
        assert_eq!(
            reason(&io::Error::other(inner)),
            Reason(c"errno", libc::EACCES)
        );
        #[derive(Debug)]
        struct PrivateContext;
        impl std::fmt::Display for PrivateContext {
            fn fmt(&self, _: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                panic!("maintenance diagnostics must never format the source error");
            }
        }
        impl Error for PrivateContext {}
        let sensitive = io::Error::other(PrivateContext);
        assert_eq!(reason(&sensitive), Reason(c"check_failed", 0));
        let result = check::<()>(c"diagnostic_test", Err(sensitive.into()));
        assert!(result.unwrap_err().is::<io::Error>());
        assert_eq!(check(c"diagnostic_test", Ok(42)).unwrap(), 42);
    }
}
