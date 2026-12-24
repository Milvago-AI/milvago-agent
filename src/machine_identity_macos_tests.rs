//! Run only via the private macOS keychain runner. No system-store selector
//! or fixture password is accepted from a command line or environment.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use core_foundation::base::{CFTypeRef, TCFType};
use security_framework::os::macos::keychain::CreateOptions;
use std::{
    io::Write,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
};

unsafe extern "C" {
    fn SecKeychainLock(keychain: CFTypeRef) -> i32;
    fn SecKeychainDelete(keychain: CFTypeRef) -> i32;
}

struct Fixture(SecKeychain);

impl Drop for Fixture {
    fn drop(&mut self) {
        // SAFETY: this live, non-null handle comes only from CreateOptions
        // in a new private directory. Never delete a reopened keychain.
        let status = unsafe { SecKeychainDelete(self.0.as_CFTypeRef()) };
        if status != 0 && !std::thread::panicking() {
            panic!("test keychain cleanup failed ({status})");
        }
    }
}

fn lookup(path: &Path) -> Result<Aes256Gcm> {
    device_cipher(&read_device_key(path)?)
}

const SERVICE: &str = "ai.milvago.device-key.v1";
const TEST: &str = "hybrid::machine::service_tests::macos::private_keychain";
const ORG: &str = "00000000-0000-4000-8000-000000000001";
const DEVICE: &str = "00000000-0000-4000-8000-000000000002";

#[test]
#[ignore = "requires the sandboxed macOS keychain runner"]
fn private_keychain() -> Result<()> {
    let dir = std::env::current_dir()?;
    assert_eq!(dir, Path::new(&std::env::var("CFFIXED_USER_HOME")?));
    assert_eq!(dir, Path::new(&std::env::var("HOME")?));
    assert!(
        dir.file_name()
            .unwrap()
            .as_encoded_bytes()
            .starts_with(b"milvago-keychain.")
    );
    let meta = dir.metadata()?;
    assert_eq!(meta.mode() & 0o777, 0o700);
    assert_ne!(meta.uid(), 0);
    #[cfg(debug_assertions)]
    assert!(PROBE_KEY.get().is_none());
    let path = dir.join("fixture.keychain");
    let initial = SecKeychain::user_interaction_allowed()?;
    if std::env::var("MILVAGO_TEST_KEYCHAIN_CHILD").as_deref() == Ok("1") {
        let (id, authority): (Identity, String) = serde_json::from_reader(std::io::stdin().lock())?;
        let cipher = lookup(&path)?;
        assert_eq!(SecKeychain::user_interaction_allowed()?, initial);
        assert!(id.organization == ORG && id.device == DEVICE);
        for bad in [
            device_context("different", DEVICE, &id.certificate)?,
            device_context(ORG, "different", &id.certificate)?,
            device_context(ORG, DEVICE, "different")?,
        ] {
            assert!(open_with(&cipher, &id.wrapped_key, &bad).is_err());
        }
        let context = device_context(ORG, DEVICE, &id.certificate)?;
        let identity = DeviceIdentity {
            certificate: STANDARD.decode(&id.certificate)?.into(),
            key: PrivatePkcs8KeyDer::from(open_with(&cipher, &id.wrapped_key, &context)?).into(),
        };
        authenticate(identity, STANDARD.decode(authority)?.into())?;
        println!("verified child mTLS X25519MLKEM768 AES256 ML-DSA-87 {EDITION}");
        return Ok(());
    }

    let password = Zeroizing::new(uuid::Uuid::new_v4().to_string());
    let mut created = Fixture(CreateOptions::new().password(&password).create(&path)?);
    let other = match EDITION {
        "community" => "commercial",
        "commercial" => "community",
        _ => return Err("unrecognized edition".into()),
    };
    created.0.add_generic_password(SERVICE, other, &[42; 32])?;
    created
        .0
        .add_generic_password("test.other", EDITION, &[43; 32])?;
    assert!(lookup(&path).is_err());
    assert!(prepare_at(&path, &|| Err("expired lease".into())).is_err());
    assert!(lookup(&path).is_err());
    prepare_at(&path, &|| Ok(()))?;
    let first = read_device_key(&path)?;
    assert!(first.len() == 32 && first.iter().any(|b| *b != 0));
    assert!(first.as_slice() != [42; 32]);
    assert!(first.as_slice() != [43; 32]);
    prepare_at(&path, &|| Ok(()))?;
    assert!(*read_device_key(&path)? == *first);
    assert!(created.0.find_generic_password(SERVICE, other)?.0.as_ref() == &[42; 32]);
    provision_boundaries(&dir, &first)?;
    println!("fresh machine key created and preserved on retry");
    let cipher = lookup(&path)?;
    assert_eq!(SecKeychain::user_interaction_allowed()?, initial);
    let (id, authority) =
        issue_identity(ORG, DEVICE, |raw, context| seal_with(&cipher, raw, context))?;
    let context = device_context(ORG, DEVICE, &id.certificate)?;
    {
        let _quiet = initial
            .then(SecKeychain::disable_user_interaction)
            .transpose()?;
        lookup(&path)?;
        assert!(!SecKeychain::user_interaction_allowed()?);
    }
    std::thread::scope(|s| {
        for _ in 0..8 {
            s.spawn(|| {
                let key = lookup(&path).unwrap();
                let _raw = Zeroizing::new(open_with(&key, &id.wrapped_key, &context).unwrap());
            });
        }
    });
    let mut child = Command::new(std::env::current_exe()?)
        .args(["--ignored", "--exact", TEST, "--nocapture"])
        .env("MILVAGO_TEST_KEYCHAIN_CHILD", "1")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut pipe = child.stdin.take().unwrap();
    pipe.write_all(&serde_json::to_vec(&(&id, authority))?)?;
    drop(pipe);
    let output = child.wait_with_output()?;
    assert!(output.status.success());
    let proof = format!("verified child mTLS X25519MLKEM768 AES256 ML-DSA-87 {EDITION}");
    assert!(
        String::from_utf8(output.stdout)?
            .lines()
            .any(|line| line == proof)
    );
    println!("{proof}");

    // SAFETY: only lock the live fixture created above, never the default.
    assert_eq!(unsafe { SecKeychainLock(created.0.as_CFTypeRef()) }, 0);
    assert!(matches!(lookup(&path), Err(e) if e.to_string() == "device keychain unavailable"));
    assert!(prepare_at(&path, &|| Ok(())).is_err());
    println!("locked keychain rejected before lookup");
    created.0.unlock(Some(&password))?;
    println!("private keychain reopened");
    let _raw = Zeroizing::new(open_with(&lookup(&path)?, &id.wrapped_key, &context)?);
    created
        .0
        .set_generic_password(SERVICE, EDITION, &[44; 32])?;
    assert!(open_with(&lookup(&path)?, &id.wrapped_key, &context).is_err());
    for bad in [&[0; 32][..], &[1; 31], &[1; 33]] {
        created.0.set_generic_password(SERVICE, EDITION, bad)?;
        assert!(lookup(&path).is_err());
        assert!(prepare_at(&path, &|| Ok(())).is_err());
        assert!(
            created
                .0
                .find_generic_password(SERVICE, EDITION)?
                .0
                .as_ref()
                == bad
        );
    }
    assert_eq!(SecKeychain::user_interaction_allowed()?, initial);
    Ok(())
}

// Exercise a stale lease before the add, a lost completion after the add,
// and another creator winning between the first lookup and the atomic add.
fn provision_boundaries(dir: &Path, first: &[u8]) -> Result<()> {
    use std::cell::Cell;
    for phase in ["before", "after", "duplicate"] {
        let path = dir.join(format!("fixture.keychain.{phase}.keychain"));
        let password = Zeroizing::new(uuid::Uuid::new_v4().to_string());
        let created = Fixture(CreateOptions::new().password(&password).create(&path)?);
        let count = Cell::new(0);
        let lease = || -> Result<()> {
            let at = count.get() + 1;
            count.set(at);
            match (phase, at) {
                ("before", 2) | ("after", 3) => return Err("expired lease".into()),
                ("duplicate", 2) => created
                    .0
                    .add_generic_password(SERVICE, EDITION, &[45; 32])?,
                _ => (),
            }
            Ok(())
        };
        let error = prepare_at(&path, &lease).unwrap_err();
        if phase == "duplicate" {
            let os_error = error
                .downcast_ref::<security_framework::base::Error>()
                .unwrap();
            assert_eq!(os_error.code(), -25299);
            assert!(read_device_key(&path)?.as_slice() == [45; 32]);
        } else {
            assert_eq!(error.to_string(), "expired lease");
        }
        if phase == "before" {
            assert!(read_device_key(&path).is_err());
        } else {
            let saved = read_device_key(&path)?;
            assert!(saved.as_slice() != first);
            prepare_at(&path, &|| Ok(()))?;
            assert!(*read_device_key(&path)? == *saved);
        }
    }
    println!("confirmed lease interruption and duplicate protection");
    Ok(())
}
