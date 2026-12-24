//! Exercise the real credential reader and TLS signing path after a cold boot.
//! Linux runs under systemd in a disposable guest. macOS uses a private test keychain.
use super::*;
use crate::{
    agent_channel::{DeviceIdentity, operational},
    hybrid::{EDITION, Identity, device_context},
};
use rcgen::{CertificateParams, KeyPair, PKCS_ML_DSA_87};
use rustls::{
    crypto::aws_lc_rs::default_provider,
    pki_types::{CertificateDer, PrivatePkcs8KeyDer},
};

#[cfg(target_os = "macos")]
#[path = "machine_identity_macos_tests.rs"]
mod macos;

fn issue_identity(
    org: &str,
    device: &str,
    seal: impl FnOnce(&[u8], &[u8]) -> Result<Vec<u8>>,
) -> Result<(Identity, String)> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    let key = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_87)?);
    let issuer_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_87)?);
    let mut ca = CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let issuer = rcgen::CertifiedIssuer::self_signed(ca, &*issuer_key)?;
    let mut leaf = CertificateParams::default();
    leaf.distinguished_name = rcgen::DistinguishedName::new();
    leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth];
    leaf.not_after = (std::time::SystemTime::now() + std::time::Duration::from_secs(86400)).into();
    leaf.not_before = (std::time::SystemTime::now() - std::time::Duration::from_secs(60)).into();
    let cert = leaf.signed_by(&*key, &issuer)?;
    let certificate = STANDARD.encode(cert.der());
    let identity = Identity {
        device: device.into(),
        organization: org.into(),
        wrapped_key: seal(
            key.serialized_der(),
            &device_context(org, device, &certificate)?,
        )?,
        certificate,
    };
    Ok((identity, STANDARD.encode(issuer.der())))
}

#[cfg(target_os = "linux")]
#[test]
#[ignore = "requires isolated systemd services and a persistent test state directory"]
fn linux_service_reopens_ml_dsa_identity() -> Result<()> {
    use base64::{Engine, engine::general_purpose::STANDARD};
    use std::{
        io::{Read, Write},
        os::unix::fs::OpenOptionsExt,
        path::PathBuf,
    };

    let uid = unsafe { libc::geteuid() };
    assert_ne!(uid, 0);
    assert!(PROBE_KEY.get().is_none());
    let state = PathBuf::from(std::env::var("STATE_DIRECTORY")?);
    assert_eq!(
        state,
        PathBuf::from(format!("/var/lib/milvago-test-{}", EDITION))
    );
    let dir = crate::protected_unix::Directory::open(&state, uid, true)?;
    let phase = std::env::var("MILVAGO_TEST_IDENTITY_PHASE")?;
    let name = "wrapped-test-identity.json";
    let org = "00000000-0000-4000-8000-000000000001";
    let device = "00000000-0000-4000-8000-000000000002";
    if phase == "create" {
        let record = issue_identity(org, device, seal)?;
        let mut output = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(state.join(name))?;
        output.write_all(&serde_json::to_vec(&record)?)?;
        output.sync_all()?;
    }
    let mut raw = Vec::new();
    dir.open_regular(name, 32768, true)?
        .take(32769)
        .read_to_end(&mut raw)?;
    assert!(raw.len() <= 32768);
    let (id, authority): (Identity, String) = serde_json::from_slice(&raw)?;
    assert!(id.device == device && id.organization == org);
    let context = device_context(org, device, &id.certificate)?;
    let wrapped = &id.wrapped_key;
    if phase == "absent" {
        assert!(machine_key().is_err());
        assert!(open(wrapped, &context).is_err());
        return Ok(());
    }
    if phase == "replaced" {
        cipher()?;
        assert!(open(wrapped, &context).is_err());
        return Ok(());
    }
    assert!(matches!(phase.as_str(), "create" | "resume"));
    assert!(open(wrapped, &device_context(device, org, &id.certificate)?).is_err());
    let identity = DeviceIdentity {
        certificate: STANDARD.decode(&id.certificate)?.into(),
        key: PrivatePkcs8KeyDer::from(open(wrapped, &context)?).into(),
    };
    authenticate(identity, STANDARD.decode(authority)?.into())
}

// A successful decrypt alone cannot prove that the provisioned key can
// authenticate. Use a fresh server challenge and verify the actual peer.
fn authenticate(identity: DeviceIdentity, authority: CertificateDer<'static>) -> Result<()> {
    use rustls::{
        ClientConnection, RootCertStore, ServerConfig, ServerConnection,
        server::WebPkiClientVerifier,
    };
    use std::sync::Arc;
    let expected = identity.certificate.clone();
    let host = "agent.example.test";
    let key = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_87)?);
    let issuer_key = Zeroizing::new(KeyPair::generate_for(&PKCS_ML_DSA_87)?);
    let mut ca = CertificateParams::default();
    ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let issuer = rcgen::CertifiedIssuer::self_signed(ca, &*issuer_key)?;
    let mut leaf = CertificateParams::new(vec![host.to_owned()])?;
    leaf.distinguished_name = rcgen::DistinguishedName::new();
    leaf.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let server = leaf.signed_by(&*key, &issuer)?;
    let config = operational(default_provider(), issuer.der().clone(), identity)?;
    let mut client = ClientConnection::new(Arc::new(config), host.try_into()?)?;
    let provider = Arc::new(default_provider());
    let mut roots = RootCertStore::empty();
    roots.add(authority)?;
    let verify =
        WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider.clone()).build()?;
    let config = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(verify)
        .with_single_cert(
            vec![server.der().clone()],
            PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
        )?;
    let mut peer = ServerConnection::new(Arc::new(config))?;
    for _ in 0..16 {
        let mut out = Vec::new();
        client.write_tls(&mut out)?;
        let mut records = out.as_slice();
        while !records.is_empty() {
            assert_ne!(peer.read_tls(&mut records)?, 0);
            peer.process_new_packets()?;
        }
        out.clear();
        peer.write_tls(&mut out)?;
        let mut records = out.as_slice();
        while !records.is_empty() {
            assert_ne!(client.read_tls(&mut records)?, 0);
            client.process_new_packets()?;
        }
        if !client.is_handshaking() && !peer.is_handshaking() {
            assert!(peer.peer_certificates() == Some(&[expected][..]));
            assert_eq!(
                peer.negotiated_key_exchange_group().unwrap().name(),
                rustls::NamedGroup::X25519MLKEM768
            );
            assert_eq!(
                peer.negotiated_cipher_suite().unwrap().suite(),
                rustls::CipherSuite::TLS13_AES_256_GCM_SHA384
            );
            return Ok(());
        }
    }
    Err("service handshake did not finish".into())
}
