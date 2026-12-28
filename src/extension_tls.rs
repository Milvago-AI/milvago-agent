//! Per-machine TLS identity for the read-only Firefox update endpoint.
//! The constrained CA key is generated in memory, signs one leaf, and is never
//! persisted. Only the leaf key is stored, protected by machine DPAPI on Windows.
use crate::Result;
use rcgen::{BasicConstraints, CertificateParams, DnType, ExtendedKeyUsagePurpose,
    GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose, NameConstraints};
use rustls::{ServerConfig, pki_types::{CertificateDer, PrivatePkcs8KeyDer}};
use serde::{Deserialize, Serialize};
use std::{fs, path::{Path, PathBuf}, sync::Arc};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroize;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Identity {
    purpose: String,
    edition: String,
    expires: i64,
    ca: Vec<u8>,
    certificate: Vec<u8>,
    key: Vec<u8>,
}
impl Drop for Identity {
    fn drop(&mut self) { self.key.zeroize(); }
}

fn plain_path(path: &Path) -> Result<()> {
    for part in path.ancestors() {
        match fs::symlink_metadata(part) {
            Ok(meta) => {
                if meta.file_type().is_symlink() { return Err("redirected TLS path refused".into()); }
                #[cfg(windows)] {
                    use std::os::windows::fs::MetadataExt;
                    if meta.file_attributes() & 0x400 != 0 { return Err("redirected TLS path refused".into()); }
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub fn directory(state: &Path) -> Result<PathBuf> {
    Ok(state.parent().ok_or("TLS parent missing")?.join("tls"))
}

fn generate() -> Result<Identity> {
    let now = OffsetDateTime::now_utc();
    let until = now + Duration::days(5 * 365);
    let mut ca = CertificateParams::default();
    ca.distinguished_name.push(DnType::CommonName,
        format!("Milvago {} local extension CA", crate::extension_update::EDITION));
    ca.not_before = now - Duration::minutes(5);
    ca.not_after = until;
    ca.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    ca.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    ca.name_constraints = Some(NameConstraints {
        permitted_subtrees: vec![
            GeneralSubtree::DnsName("localhost".into()),
            GeneralSubtree::IpAddress("127.0.0.1/32".parse().map_err(|_| "invalid loopback subnet")?),
        ],
        excluded_subtrees: vec![],
    });
    let ca_key = KeyPair::generate()?;
    let root = ca.self_signed(&ca_key)?;
    let issuer = Issuer::new(ca, ca_key);
    let leaf_key = KeyPair::generate()?;
    let mut leaf = CertificateParams::new(vec!["127.0.0.1".into(), "localhost".into()])?;
    leaf.distinguished_name.push(DnType::CommonName, "Milvago local extension service");
    leaf.not_before = now - Duration::minutes(5);
    leaf.not_after = until;
    leaf.key_usages = vec![KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    let certificate = leaf.signed_by(&leaf_key, &issuer)?;
    Ok(Identity {
        purpose: "milvago.extension-tls.v1".into(),
        edition: crate::extension_update::EDITION.into(),
        expires: until.unix_timestamp(),
        ca: root.der().to_vec(), certificate: certificate.der().to_vec(),
        key: leaf_key.serialize_der(),
    })
}

fn load(home: &Path) -> Result<Identity> {
    let file = home.join("identity.bin");
    plain_path(&file)?;
    if fs::metadata(&file)?.len() > 65536 { return Err("TLS identity too large".into()); }
    decode(crate::os_wrap(&fs::read(file)?, false)?)
}

fn decode(mut plaintext: Vec<u8>) -> Result<Identity> {
    let parsed = serde_json::from_slice::<Identity>(&plaintext);
    plaintext.zeroize();
    let identity = parsed?;
    if identity.purpose != "milvago.extension-tls.v1"
        || identity.edition != crate::extension_update::EDITION
        || identity.ca.is_empty() || identity.certificate.is_empty() || identity.key.is_empty() {
        return Err("TLS identity rejected".into());
    }
    Ok(identity)
}

fn config(identity: &Identity) -> Result<Arc<ServerConfig>> {
    // Keep the installed Firefox CA and ECDSA leaf. Only the key exchange
    // changes. Browser authentication is independent of the device mTLS profile.
    #[cfg(all(unix, feature = "hybrid-channel"))]
    let builder = {
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups.retain(|group| group.name() == rustls::NamedGroup::X25519MLKEM768);
        if provider.kx_groups.len() != 1 {
            return Err("Firefox hybrid key exchange unavailable".into());
        }
        ServerConfig::builder_with_provider(provider.into())
            .with_protocol_versions(&[&rustls::version::TLS13])?
    };
    #[cfg(not(all(unix, feature = "hybrid-channel")))]
    let builder = ServerConfig::builder_with_provider(rustls::crypto::ring::default_provider().into())
        .with_safe_default_protocol_versions()?;
    Ok(Arc::new(builder
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from(identity.certificate.clone()), CertificateDer::from(identity.ca.clone())],
            PrivatePkcs8KeyDer::from(identity.key.clone()).into())?))
}

/// Called by the privileged installer after applying directory ACLs. Preserve the
/// identity through ordinary upgrades, so already running Firefox trusts the new
/// agent immediately. Renewal changes trust only when within 60 days of expiry.
pub fn prepare(home: &Path) -> Result<serde_json::Value> {
    plain_path(home)?;
    fs::create_dir_all(home)?;
    let identity = if home.join("identity.bin").exists() {
        let current = load(home)?;
        if current.expires > (OffsetDateTime::now_utc() + Duration::days(60)).unix_timestamp() {
            current
        } else { generate()? }
    } else { generate()? };
    config(&identity)?;
    let mut plaintext = serde_json::to_vec(&identity)?;
    let encrypted = crate::os_wrap(&plaintext, true);
    plaintext.zeroize();
    crate::atomic_private(&home.join("identity.bin"), &encrypted?)?;
    crate::atomic_private(&home.join("extension-ca.cer"), &identity.ca)?;
    Ok(serde_json::json!({"ok":true,"expires":identity.expires,
        "ca_sha256": crate::sha256_hex(&identity.ca)}))
}

pub fn server_config(home: &Path) -> Result<Arc<ServerConfig>> {
    config(&load(home)?)
}

#[cfg(all(target_os = "macos", feature = "portable-proxy"))]
pub(super) mod installed {
    use super::*;
    use crate::protected_unix::Directory;
    use rustls::{RootCertStore, client::{WebPkiServerVerifier, danger::ServerCertVerifier},
        pki_types::{ServerName, UnixTime}};
    use std::io::ErrorKind;

    const KEY: &str = "extension-tls-identity.bin";
    const CA: &str = "extension-ca.cer";
    const LIMIT: usize = 65536;

    pub(crate) fn service(home: &Path) -> Result<Arc<ServerConfig>> {
        if !crate::proxy::service_health::installed_home(home) {
            return server_config(&directory(home)?);
        }
        crate::proxy::verify_service_startup()?;
        let uid = unsafe { libc::geteuid() };
        let state = Directory::open(home, uid, true)?;
        // A pre-provisioned sibling is authoritative. Never fall through to a
        // new identity when the legacy directory exists but is unreadable.
        let legacy = directory(home)?;
        match fs::symlink_metadata(&legacy) {
            Ok(_) => {
                let dir = Directory::open(&legacy, uid, true)?;
                preconfigured(&state, &dir)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => provision(&state),
            Err(e) => Err(e.into()),
        }
    }

    fn preconfigured(state: &Directory, dir: &Directory) -> Result<Arc<ServerConfig>> {
        state.require_absent(KEY)?;
        state.require_absent(CA)?;
        let identity = read_identity(dir.read("identity.bin", LIMIT, true)?)?;
        checked(&identity, &dir.read(CA, LIMIT, true)?)
    }

    fn read_identity(bytes: Vec<u8>) -> Result<Identity> {
        // Do not surface malformed private file contents through service logs.
        decode(bytes).map_err(|_| "invalid local extension identity".into())
    }

    fn checked(identity: &Identity, public: &[u8]) -> Result<Arc<ServerConfig>> {
        if identity.ca != public || identity.expires <= OffsetDateTime::now_utc().unix_timestamp() {
            return Err("invalid or expired local extension identity".into());
        }
        // Verify the stored chain for both advertised names. This trust store
        // is private to this check and never changes browser or system trust.
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(public.to_vec()))?;
        let verifier = WebPkiServerVerifier::builder_with_provider(
            roots.into(), rustls::crypto::ring::default_provider().into()).build()?;
        for host in ["127.0.0.1", "localhost"] {
            verifier.verify_server_cert(&CertificateDer::from(identity.certificate.as_slice()),
                &[], &ServerName::try_from(host)?, &[], UnixTime::now())?;
        }
        config(identity)
    }

    pub(crate) fn provision(state: &Directory) -> Result<Arc<ServerConfig>> {
        let identity = match state.read(KEY, LIMIT, true) {
            Ok(bytes) => read_identity(bytes)?,
            Err(e) if e.kind() == ErrorKind::NotFound => {
                state.require_absent(CA)?;
                let fresh = generate()?;
                checked(&fresh, &fresh.ca)?;
                let data = zeroize::Zeroizing::new(serde_json::to_vec(&fresh)?);
                state.create_private_once(KEY, &data, LIMIT)?;
                read_identity(state.read(KEY, LIMIT, true)?)?
            }
            Err(e) => return Err(e.into()),
        };
        // A crash between publications can only require re-export of the
        // same certificate. A missing key with a surviving CA is an error.
        match state.read(CA, LIMIT, true) {
            Ok(public) => checked(&identity, &public),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                checked(&identity, &identity.ca)?;
                state.create_private_once(CA, &identity.ca, LIMIT)?;
                checked(&identity, &state.read(CA, LIMIT, true)?)
            }
            Err(e) => Err(e.into()),
        }
    }
    #[cfg(test)]
    mod tests {
        use super::*;
        use std::os::unix::fs::{symlink, PermissionsExt};

        fn fixture() -> (tempfile::TempDir, Directory) {
            let home = tempfile::tempdir().unwrap();
            fs::set_permissions(home.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let state = Directory::fixture(home.path()).unwrap();
            (home, state)
        }

        #[test]
        fn first_launch_restart_and_interrupted_public_export() {
            let (home, state) = fixture();
            provision(&state).unwrap();
            let public = state.read(CA, LIMIT, true).unwrap();
            let key = zeroize::Zeroizing::new(state.read(KEY, LIMIT, true).unwrap());
            for name in [KEY, CA] {
                assert_eq!(fs::metadata(home.path().join(name)).unwrap().permissions().mode() & 0o777, 0o600);
            }
            drop(state);
            let reopened = Directory::fixture(home.path()).unwrap();
            provision(&reopened).unwrap();
            fs::remove_file(home.path().join(CA)).unwrap();
            provision(&reopened).unwrap();
            assert_eq!(public, reopened.read(CA, LIMIT, true).unwrap());
            assert!(*key == reopened.read(KEY, LIMIT, true).unwrap());
            let (_other, second) = fixture();
            provision(&second).unwrap();
            assert_ne!(public, second.read(CA, LIMIT, true).unwrap());
        }

        #[test]
        fn never_rotates_damaged_expired_or_foreign_material() {
            let (home, state) = fixture();
            provision(&state).unwrap();
            let file = home.path().join(KEY);
            let public = state.read(CA, LIMIT, true).unwrap();
            let original = zeroize::Zeroizing::new(state.read(KEY, LIMIT, true).unwrap());
            for change in 0..5 {
                let mut value = decode(original.to_vec()).unwrap();
                match change {
                    0 => value.expires = 0,
                    1 => value.edition = "other".into(),
                    2 => value.certificate = generate().unwrap().certificate.clone(),
                    3 => value.ca = generate().unwrap().ca.clone(),
                    _ => value.key.clear(),
                }
                let bytes = zeroize::Zeroizing::new(serde_json::to_vec(&value).unwrap());
                fs::write(&file, &*bytes).unwrap();
                assert!(provision(&state).is_err());
                assert!(fs::read(&file).unwrap() == *bytes);
                assert_eq!(public, state.read(CA, LIMIT, true).unwrap());
            }
            for bytes in [vec![0; LIMIT + 1], b"partial".to_vec()] {
                fs::write(&file, &bytes).unwrap();
                assert!(provision(&state).is_err());
                assert!(fs::read(&file).unwrap() == bytes);
            }
            fs::remove_file(&file).unwrap();
            assert!(provision(&state).is_err());
            state.require_absent(KEY).unwrap();
            assert_eq!(public, state.read(CA, LIMIT, true).unwrap());
        }

        #[test]
        fn rejects_mismatched_public_copy_and_unsafe_files() {
            let (home, state) = fixture();
            provision(&state).unwrap();
            let public = home.path().join(CA);
            let private = home.path().join(KEY);
            let ca = state.read(CA, LIMIT, true).unwrap();
            fs::write(&public, b"different").unwrap();
            assert!(provision(&state).is_err());
            assert_eq!(fs::read(&public).unwrap(), b"different");
            fs::write(&public, ca).unwrap();
            fs::set_permissions(&private, fs::Permissions::from_mode(0o644)).unwrap();
            assert!(provision(&state).is_err());
            fs::set_permissions(&private, fs::Permissions::from_mode(0o600)).unwrap();
            fs::hard_link(&private, home.path().join("other")).unwrap();
            assert!(provision(&state).is_err());
            fs::remove_file(&private).unwrap();
            symlink("other", &private).unwrap();
            assert!(provision(&state).is_err());
            assert!(private.is_symlink());
        }

        #[test]
        fn interrupted_temporary_recovers_only_after_writer_stops() {
            let (home, state) = fixture();
            let pending = format!(".{KEY}.pending");
            let path = home.path().join(&pending);
            state.create_private_once(&pending, b"incomplete", LIMIT).unwrap();
            let writer = state.open_regular(&pending, LIMIT, true).unwrap();
            fs2::FileExt::try_lock_exclusive(&writer).unwrap();
            assert!(provision(&state).is_err());
            assert_eq!(fs::read(&path).unwrap(), b"incomplete");
            drop(writer);
            provision(&state).unwrap();
            state.require_absent(&pending).unwrap();
            assert!(state.create_private_once(KEY, b"other", LIMIT).is_err());
            provision(&state).unwrap();
        }

        #[test]
        fn preconfigured_identity_is_read_only_and_cannot_mask_another_pair() {
            let (home, legacy) = fixture();
            let (other, state) = fixture();
            prepare(home.path()).unwrap();
            let public = legacy.read(CA, LIMIT, true).unwrap();
            preconfigured(&state, &legacy).unwrap();
            assert_eq!(fs::read_dir(other.path()).unwrap().count(), 0);
            fs::write(home.path().join(CA), b"wrong").unwrap();
            assert!(preconfigured(&state, &legacy).is_err());
            assert_eq!(fs::read_dir(other.path()).unwrap().count(), 0);
            fs::write(home.path().join(CA), &public).unwrap();
            provision(&state).unwrap();
            assert!(preconfigured(&state, &legacy).is_err());
            assert_eq!(public, legacy.read(CA, LIMIT, true).unwrap());
        }

        #[test]
        fn only_verified_service_can_provision_installed_state() {
            let (home, _state) = fixture();
            assert!(service(home.path()).is_err());
            assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
            let installed = Path::new("/Library/Application Support/Milvago")
                .join(crate::extension_update::EDITION).join("state");
            assert!(crate::proxy::service_health::installed_home(&installed));
            assert!(crate::proxy::verify_service_startup().is_err());
            assert!(service(&installed).is_err());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unique_machine_identity_and_repair_preserves_trust() {
        let a = tempfile::tempdir().unwrap();
        let b = tempfile::tempdir().unwrap();
        let first = prepare(a.path()).unwrap();
        assert_eq!(prepare(a.path()).unwrap(), first);
        assert_ne!(prepare(b.path()).unwrap()["ca_sha256"], first["ca_sha256"]);
        #[cfg_attr(not(windows), allow(unused_variables))]
        let identity = load(a.path()).unwrap();
        assert!(server_config(a.path()).is_ok());
        #[cfg(windows)]
        assert!(!fs::read(a.path().join("identity.bin")).unwrap()
            .windows(identity.key.len()).any(|part| part == identity.key));
    }
    #[test]
    fn damaged_identity_is_not_silently_replaced() {
        let home = tempfile::tempdir().unwrap();
        prepare(home.path()).unwrap();
        let file = home.path().join("identity.bin");
        let mut raw = fs::read(&file).unwrap();
        let end = raw.len() - 1;
        raw[end] ^= 1;
        fs::write(file, raw).unwrap();
        assert!(prepare(home.path()).is_err());
        assert!(server_config(home.path()).is_err());
    }
}
