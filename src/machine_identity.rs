//! Wrap only device TLS keys. A copy of the agent directory, including
//! its historical state.key, must not suffice to authenticate the device.
use crate::Result;
#[cfg(unix)]
use zeroize::Zeroizing;

#[cfg(unix)]
use aes_gcm::{
    Aes256Gcm,
    aead::{Aead, KeyInit, Payload},
};

#[cfg(target_os = "macos")]
use security_framework::os::macos::keychain::SecKeychain;

#[cfg(target_os = "macos")]
fn with_keychain_ui_disabled<T>(read: impl FnOnce() -> Result<T>) -> Result<T> {
    // The framework guard always re-enables interaction on drop. Serialize
    // device reads and never create a guard when a caller already disabled UI.
    static READ: std::sync::Mutex<()> = std::sync::Mutex::new(());
    let _lock = READ.lock().map_err(|_| "keychain access interrupted")?;
    let initial = SecKeychain::user_interaction_allowed()?;
    let guard = initial
        .then(SecKeychain::disable_user_interaction)
        .transpose()?;
    if SecKeychain::user_interaction_allowed()? {
        return Err("interactive keychain access refused".into());
    }
    let result = read();
    drop(guard);
    if SecKeychain::user_interaction_allowed()? != initial {
        return Err("keychain interaction state changed".into());
    }
    result
}

#[cfg(target_os = "macos")]
const SYSTEM_KEYCHAIN: &str = "/Library/Keychains/System.keychain";

// Keep the classification from the failing call. A probe in another process
// or even a subsequent status check can observe a different keychain state.
#[cfg(any(target_os = "macos", test))]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum KeychainFailure {
    StatusCheck,
    Locked,
    Unreadable,
    ReadOnly,
}

#[cfg(any(target_os = "macos", test))]
impl std::fmt::Display for KeychainFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("device keychain unavailable")
    }
}

#[cfg(any(target_os = "macos", test))]
impl std::error::Error for KeychainFailure {}

#[cfg(any(target_os = "macos", test))]
fn require_keychain_status(result: i32, status: u32, writing: bool) -> Result<()> {
    const UNLOCKED: u32 = 1;
    const READABLE: u32 = 2;
    const WRITABLE: u32 = 4;
    let required = UNLOCKED | READABLE | if writing { WRITABLE } else { 0 };
    if result == 0 && status & required == required {
        return Ok(());
    }
    let failure = if result != 0 {
        KeychainFailure::StatusCheck
    } else if status & UNLOCKED == 0 {
        KeychainFailure::Locked
    } else if status & READABLE == 0 {
        KeychainFailure::Unreadable
    } else {
        KeychainFailure::ReadOnly
    };
    Err(failure.into())
}

#[cfg(target_os = "macos")]
fn read_device_key(path: &std::path::Path) -> Result<Zeroizing<Vec<u8>>> {
    access_device_key(path, None)
}

#[cfg(target_os = "macos")]
fn check_keychain_access(keychain: &SecKeychain, writing: bool) -> Result<()> {
    use core_foundation::base::{CFTypeRef, TCFType};
    unsafe extern "C" {
        fn SecKeychainGetStatus(keychain: CFTypeRef, status: *mut u32) -> i32;
    }
    let mut status = 0;
    // SAFETY: the live keychain owns a non-null reference and status
    // is a writable SecKeychainStatus (UInt32) until this call returns.
    let result = unsafe { SecKeychainGetStatus(keychain.as_CFTypeRef(), &mut status) };
    require_keychain_status(result, status, writing)
}

#[cfg(all(target_os = "macos", feature = "portable-proxy"))]
pub(super) fn check_install_keychain() -> Result<()> {
    // This is only an early refusal. An existing item may require read access
    // alone. Recheck access at every lookup or creation under its own lease.
    with_keychain_ui_disabled(|| {
        let keychain = SecKeychain::open(std::path::Path::new(SYSTEM_KEYCHAIN))?;
        check_keychain_access(&keychain, false)
    })
}

#[cfg(target_os = "macos")]
fn access_device_key(
    path: &std::path::Path,
    create_lease: Option<&dyn Fn() -> Result<()>>,
) -> Result<Zeroizing<Vec<u8>>> {
    const ITEM_NOT_FOUND: i32 = -25300;
    const SERVICE: &str = "ai.milvago.device-key.v1";
    with_keychain_ui_disabled(|| {
        let keychain = SecKeychain::open(path)?;
        // A lookup can implicitly request an unlock. Refuse locked stores
        // before asking for the item, with UI disabled during both operations.
        check_keychain_access(&keychain, false)?;
        let lookup = || keychain.find_generic_password(SERVICE, super::EDITION);
        let (secret, _) = match lookup() {
            Ok(item) => item,
            Err(error) if error.code() == ITEM_NOT_FOUND => {
                let Some(lease) = create_lease else {
                    return Err(error.into());
                };
                let mut key = Zeroizing::new([0u8; 32]);
                crate::fill_random(&mut *key);
                device_cipher(&*key)?;
                lease()?;
                check_keychain_access(&keychain, true)?;
                // Add only. A concurrent creator or a denied read must never
                // lead to changing an existing item's password or its ACL.
                keychain.add_generic_password(SERVICE, super::EDITION, &*key)?;
                lease()?;
                check_keychain_access(&keychain, false)?;
                let item = lookup()?;
                if item.0.as_ref() != key.as_slice() {
                    return Err("device key confirmation failed".into());
                }
                item
            }
            Err(error) => return Err(error.into()),
        };
        if secret.as_ref().len() != 32 {
            return Err("invalid device wrapping key".into());
        }
        Ok(Zeroizing::new(secret.as_ref().to_vec()))
    })
}

#[cfg(target_os = "macos")]
fn machine_key() -> Result<Zeroizing<Vec<u8>>> {
    // All ordinary reads and recovery operations are strictly read-only.
    read_device_key(std::path::Path::new(SYSTEM_KEYCHAIN))
}

#[test]
fn keychain_status_requires_access_before_lookup() {
    for creating in [false, true] {
        for flags in 0..8 {
            for extra in [0, !7u32] {
                for code in [0, -123456, i32::MIN, i32::MAX] {
                    let required = if creating { 7 } else { 3 };
                    let result = require_keychain_status(code, flags | extra, creating);
                    assert_eq!(result.is_ok(), code == 0 && flags & required == required);
                    if let Err(error) = result {
                        assert_eq!(error.to_string(), "device keychain unavailable");
                        let reason = crate::watch::cause(&*error);
                        let expected = match (code, flags) {
                            (0, 0 | 2 | 4 | 6) => "locked",
                            (0, 1 | 5) => "read permission missing",
                            (0, 3) => "write permission missing",
                            (0, _) => unreachable!(),
                            _ => "status check failed",
                        };
                        assert_eq!(reason, format!("device_keychain_unavailable: {expected}"));
                    }
                }
            }
        }
    }
}

#[cfg(all(target_os = "macos", any(test, feature = "portable-proxy")))]
fn prepare_at(path: &std::path::Path, lease: &impl Fn() -> Result<()>) -> Result<()> {
    lease()?;
    device_cipher(&access_device_key(path, Some(lease))?)?;
    lease()
}

#[cfg(all(target_os = "macos", feature = "portable-proxy"))]
pub(super) fn prepare_first_install(
    policy: &crate::proxy::peer::MacPeerPolicy,
    deadline: std::time::Instant,
    lease: &impl Fn() -> Result<()>,
) -> Result<()> {
    lease()?;
    crate::proxy::macos::require_device_key_creator(policy, deadline)
        .map_err(|_| "untrusted device key creator")?;
    prepare_at(std::path::Path::new(SYSTEM_KEYCHAIN), lease)
}

#[cfg(all(test, target_os = "macos"))]
#[test]
fn device_key_lookup_is_noninteractive_even_on_error() -> Result<()> {
    let initial = SecKeychain::user_interaction_allowed()?;
    let allowed = with_keychain_ui_disabled(|| Ok(SecKeychain::user_interaction_allowed()?))?;
    assert!(!allowed);
    assert_eq!(SecKeychain::user_interaction_allowed()?, initial);
    let error = with_keychain_ui_disabled::<()>(|| {
        assert!(!SecKeychain::user_interaction_allowed()?);
        Err("synthetic read failure".into())
    });
    assert_eq!(error.unwrap_err().to_string(), "synthetic read failure");
    assert_eq!(SecKeychain::user_interaction_allowed()?, initial);
    Ok(())
}

#[cfg(target_os = "linux")]
fn machine_key() -> Result<Zeroizing<Vec<u8>>> {
    // Every service that performs mTLS must receive this same machine secret
    // through LoadCredentialEncrypted. Never accept key material in an env var.
    let dir = std::path::PathBuf::from(
        std::env::var_os("CREDENTIALS_DIRECTORY").ok_or("missing service credentials")?,
    );
    if dir.parent() != Some(std::path::Path::new("/run/credentials")) || dir.canonicalize()? != dir
    {
        return Err("invalid credentials directory".into());
    }
    let mut secret = Zeroizing::new(vec![0; 32]);
    crate::protected_unix::systemd_credential::read(
        &dir,
        &format!("milvago-{}-device-key", super::EDITION),
        &mut secret,
    )?;
    Ok(secret)
}

#[cfg(all(unix, not(any(target_os = "macos", target_os = "linux"))))]
fn machine_key() -> Result<Zeroizing<Vec<u8>>> {
    Err("unsupported device credential store".into())
}

#[cfg(all(unix, debug_assertions))]
static PROBE_KEY: std::sync::OnceLock<Zeroizing<Vec<u8>>> = std::sync::OnceLock::new();

// The separate interop probe uses a random key in its own process. This
// hook is absent from optimized release builds and has no external input.
#[cfg(debug_assertions)]
pub fn use_ephemeral_probe_key() {
    #[cfg(unix)]
    PROBE_KEY.get_or_init(|| {
        let mut key = Zeroizing::new(vec![0; 32]);
        crate::fill_random(&mut key);
        key
    });
}

#[cfg(unix)]
fn cipher() -> Result<Aes256Gcm> {
    #[cfg(debug_assertions)]
    if let Some(probe) = PROBE_KEY.get() {
        return Aes256Gcm::new_from_slice(probe).map_err(|_| "invalid test key".into());
    }
    device_cipher(&machine_key()?)
}

#[cfg(unix)]
fn device_cipher(key: &[u8]) -> Result<Aes256Gcm> {
    if key.len() != 32 || key.iter().all(|v| *v == 0) {
        return Err("invalid device wrapping key".into());
    }
    Aes256Gcm::new_from_slice(key).map_err(|_| "invalid device wrapping key".into())
}

#[cfg(all(feature = "portable-proxy", any(target_os = "macos", all(test, unix))))]
pub(super) fn available() -> Result<()> {
    cipher().map(|_| ())
}

#[cfg(unix)]
fn seal_with(cipher: &Aes256Gcm, raw: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    let mut nonce = [0u8; 12];
    crate::fill_random(&mut nonce);
    let mut encoded = nonce.to_vec();
    encoded.extend(
        cipher
            .encrypt((&nonce).try_into()?, Payload { msg: raw, aad })
            .map_err(|_| "device key protection failed")?,
    );
    Ok(encoded)
}

#[cfg(unix)]
fn open_with(cipher: &Aes256Gcm, wrapped: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    if !(29..=16384).contains(&wrapped.len()) {
        return Err("invalid device key length".into());
    }
    cipher
        .decrypt(
            (&wrapped[..12]).try_into()?,
            Payload {
                msg: &wrapped[12..],
                aad,
            },
        )
        .map_err(|_| "device key unavailable".into())
}

pub(super) fn seal(raw: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        seal_with(&cipher()?, raw, aad)
    }
    #[cfg(windows)]
    {
        crate::os_wrap_bound(raw, true, aad)
    }
}
pub(super) fn open(wrapped: &[u8], aad: &[u8]) -> Result<Vec<u8>> {
    #[cfg(unix)]
    {
        open_with(&cipher()?, wrapped, aad)
    }
    #[cfg(windows)]
    {
        crate::os_wrap_bound(wrapped, false, aad)
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    #[test]
    fn private_key_requires_machine_secret_and_context() {
        let a = Aes256Gcm::new_from_slice(&[4; 32]).unwrap();
        let b = Aes256Gcm::new_from_slice(&[5; 32]).unwrap();
        let mut sealed = seal_with(&a, b"synthetic", b"device-context").unwrap();
        assert_eq!(
            open_with(&a, &sealed, b"device-context").unwrap(),
            b"synthetic"
        );
        assert!(open_with(&b, &sealed, b"device-context").is_err());
        assert!(open_with(&a, &sealed, b"other-context").is_err());
        for len in 0..sealed.len() {
            assert!(open_with(&a, &sealed[..len], b"device-context").is_err());
        }
        sealed[12] ^= 1;
        assert!(open_with(&a, &sealed, b"device-context").is_err());
    }
}

#[cfg(all(test, windows))]
#[test]
fn dpapi_checks_certificate_context() {
    let sealed = seal(b"synthetic", b"first").unwrap();
    assert_eq!(open(&sealed, b"first").unwrap(), b"synthetic");
    assert!(open(&sealed, b"second").is_err());
    assert!(crate::os_wrap(&sealed, false).is_err());
}

#[cfg(all(test, target_os = "linux"))]
#[test]
#[ignore = "requires an isolated service credential provisioned by the Linux test runner"]
fn linux_service_secret_wraps_device_key() {
    // Exercise the file access and AES path without the in-process probe key.
    assert!(PROBE_KEY.get().is_none());
    let blob = seal(b"synthetic", b"first").unwrap();
    assert_eq!(open(&blob, b"first").unwrap(), b"synthetic");
    assert!(open(&blob, b"other").is_err());
}

#[cfg(all(test, target_os = "linux"))]
#[test]
#[ignore = "requires an isolated invalid credential prepared by the Linux test runner"]
fn linux_service_refuses_invalid_credential() {
    assert!(PROBE_KEY.get().is_none());
    assert!(cipher().is_err());
}

#[cfg(all(debug_assertions, feature = "portable-proxy", target_os = "macos"))]
pub(super) fn probe_active() -> bool {
    PROBE_KEY.get().is_some()
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
#[path = "machine_identity_service_tests.rs"]
mod service_tests;
