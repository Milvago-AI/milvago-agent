//! Dedicated TLS profile for the agent origin. The local inspection proxy has
//! a separate provider and trust store. Never mutate the process-wide provider.
use crate::Result;
use rustls::{
    CipherSuite, ClientConfig, NamedGroup, RootCertStore, SignatureScheme,
    client::Resumption,
    crypto::CryptoProvider,
    pki_types::{CertificateDer, PrivateKeyDer},
};
use std::sync::Arc;

#[cfg(feature = "hybrid-channel")]
mod server_profile;

pub struct DeviceIdentity {
    pub certificate: CertificateDer<'static>,
    pub key: PrivateKeyDer<'static>,
}

// Milvago provisions a self-signed authority, never a leaf or intermediate.
// Check the frozen root itself, independently of server-chain verification.
#[cfg(feature = "hybrid-channel")]
pub(crate) fn validate_authority(der: &[u8]) -> Result<std::ops::Range<i64>> {
    const ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
    let (tail, cert) =
        x509_parser::parse_x509_certificate(der).map_err(|_| "invalid agent authority")?;
    let key = cert.public_key();
    let now = x509_parser::time::ASN1Time::now();
    if !tail.is_empty()
        || !cert.is_ca()
        || cert.subject() != cert.issuer()
        || now < cert.validity().not_before
        || now >= cert.validity().not_after
        || !cert
            .key_usage()
            .map_err(|_| "invalid CA usage")?
            .is_some_and(|ext| ext.value.key_cert_sign())
        || key.algorithm.algorithm.to_id_string() != ML_DSA_87
        || key.algorithm.parameters.is_some()
        || key.subject_public_key.unused_bits != 0
        || cert.signature_algorithm != cert.tbs_certificate.signature
        || cert.signature_algorithm.algorithm.to_id_string() != ML_DSA_87
        || cert.signature_algorithm.parameters.is_some()
        || cert.signature_value.unused_bits != 0
    {
        return Err("invalid ML-DSA-87 agent authority".into());
    }
    let provider = rustls::crypto::aws_lc_rs::default_provider();
    let algorithm = provider
        .signature_verification_algorithms
        .mapping
        .iter()
        .find(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
        .and_then(|(_, algorithms)| algorithms.first())
        .ok_or("ML-DSA-87 verification unavailable")?;
    algorithm
        .verify_signature(
            key.subject_public_key.data.as_ref(),
            cert.tbs_certificate.as_ref(),
            cert.signature_value.data.as_ref(),
        )
        .map_err(|_| "invalid ML-DSA-87 authority signature")?;
    Ok(cert.validity().not_before.timestamp()..cert.validity().not_after.timestamp())
}

fn restrict(mut provider: CryptoProvider) -> Result<CryptoProvider> {
    provider
        .cipher_suites
        .retain(|suite| suite.suite() == CipherSuite::TLS13_AES_256_GCM_SHA384);
    provider
        .kx_groups
        .retain(|group| group.name() == NamedGroup::X25519MLKEM768);
    if provider.kx_groups.len() != 1 || provider.cipher_suites.len() != 1 {
        return Err("hybrid-v1 unavailable".into());
    }
    let algorithms = &mut provider.signature_verification_algorithms;
    let Some(index) = algorithms
        .mapping
        .iter()
        .position(|(scheme, _)| *scheme == SignatureScheme::ML_DSA_87)
    else {
        return Err("ML-DSA-87 verification unavailable".into());
    };
    algorithms.mapping = &algorithms.mapping[index..=index];
    algorithms.all = algorithms.mapping[0].1;
    Ok(provider)
}

/// The enrollment origin needs server authentication before a device has keys.
/// The operational origin always requires a device identity.
fn profile(
    provider: CryptoProvider,
    anchor: CertificateDer<'static>,
    identity: Option<DeviceIdentity>,
) -> Result<ClientConfig> {
    // Erase the input even if provider selection or CA validation fails.
    // The AWS-LC provider erases its own copy when it imports the key.
    let identity = identity.map(|id| (id.certificate, zeroize::Zeroizing::new(id.key)));
    let provider = restrict(provider)?;
    #[cfg(feature = "hybrid-channel")]
    let validity = validate_authority(anchor.as_ref())?;
    let mut roots = RootCertStore::empty();
    roots.add(anchor)?;
    let certified = if let Some((certificate, key)) = identity {
        let signing_key = provider.key_provider.load_private_key(key.clone_key())?;
        if signing_key
            .choose_scheme(&[SignatureScheme::ML_DSA_87])
            .is_none()
        {
            return Err("device signing key must be ML-DSA-87".into());
        }
        let certified = rustls::sign::CertifiedKey::new(vec![certificate], signing_key);
        certified.keys_match()?;
        Some(certified)
    } else {
        None
    };
    let provider = Arc::new(provider);
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])?;
    #[cfg(feature = "hybrid-channel")]
    let builder = {
        let webpki =
            rustls::client::WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider)
                .build()?;
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(server_profile::ServerProfile {
                webpki,
                validity,
            }))
    };
    #[cfg(not(feature = "hybrid-channel"))]
    let builder = builder.with_root_certificates(roots);
    let mut config = match certified {
        None => builder.with_no_client_auth(),
        Some(key) => {
            builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(key)))
        }
    };
    config.resumption = Resumption::disabled();
    config.enable_early_data = false;
    Ok(config)
}

pub fn enrollment(
    provider: CryptoProvider,
    anchor: CertificateDer<'static>,
) -> Result<ClientConfig> {
    profile(provider, anchor, None)
}

pub fn operational(
    provider: CryptoProvider,
    anchor: CertificateDer<'static>,
    device: DeviceIdentity,
) -> Result<ClientConfig> {
    profile(provider, anchor, Some(device))
}

pub(crate) const REQUEST_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);

/// Scope client certificates to one authenticated origin. A caller supplies API
/// paths, never complete request URLs. No implicit OS proxy or public roots.
pub struct AgentClient {
    origin: reqwest::Url,
    client: reqwest::blocking::Client,
}

fn origin(value: &str) -> Result<reqwest::Url> {
    let url = crate::trusted_url(value)?;
    if url.scheme() != "https" || url.host_str().is_none() {
        return Err("agent origin requires HTTPS".into());
    }
    Ok(url)
}

fn endpoint(base: &reqwest::Url, path: &str) -> Result<reqwest::Url> {
    if !path.starts_with('/') || path.starts_with("//") || path.contains(['\\', '#']) {
        return Err("agent API path rejected".into());
    }
    let url = base.join(path)?;
    if url.origin() != base.origin() || !url.username().is_empty() || url.password().is_some() {
        return Err("agent API origin mismatch".into());
    }
    Ok(url)
}

impl AgentClient {
    pub fn new(
        server: &str,
        provider: CryptoProvider,
        anchor: CertificateDer<'static>,
        device: DeviceIdentity,
        proxy: Option<reqwest::Url>,
    ) -> Result<Self> {
        Self::build(server, operational(provider, anchor, device)?, proxy)
    }

    #[cfg(feature = "hybrid-channel")]
    pub(crate) fn bootstrap(
        server: &str,
        anchor: CertificateDer<'static>,
        proxy: Option<reqwest::Url>,
    ) -> Result<Self> {
        Self::build(
            server,
            enrollment(rustls::crypto::aws_lc_rs::default_provider(), anchor)?,
            proxy,
        )
    }

    fn build(server: &str, tls: ClientConfig, proxy: Option<reqwest::Url>) -> Result<Self> {
        let origin = origin(server)?;
        let mut builder = reqwest::blocking::Client::builder()
            .use_preconfigured_tls(tls)
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(REQUEST_TIMEOUT)
            .no_proxy();
        if let Some(proxy) = proxy {
            // An HTTPS proxy would receive the same client TLS configuration.
            // Only a plain CONNECT tunnel is supported with this client.
            if proxy.scheme() != "http"
                || proxy.host_str().is_none()
                || proxy.password().is_some()
                || !proxy.username().is_empty()
                || proxy.path() != "/"
                || proxy.query().is_some()
                || proxy.fragment().is_some()
            {
                return Err("invalid CONNECT proxy".into());
            }
            builder = builder.proxy(reqwest::Proxy::https(proxy)?);
        }
        Ok(Self {
            origin,
            client: builder.build()?,
        })
    }

    pub fn request(
        &self,
        method: reqwest::Method,
        path: &str,
    ) -> Result<reqwest::blocking::RequestBuilder> {
        Ok(self.client.request(method, endpoint(&self.origin, path)?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn client_identity_is_confined_to_https_origin() {
        assert!(origin("http://127.0.0.1").is_err());
        assert!(origin("https://user@agent.example.test").is_err());
        let url = origin("https://agent.example.test:8443").unwrap();
        assert_eq!(
            endpoint(&url, "/v5/policy").unwrap().as_str(),
            "https://agent.example.test:8443/v5/policy"
        );
        for bad in [
            "https://another.test/path",
            "//another.test",
            r"/\another.test",
            "/api#fragment",
            "/\t/another.test",
            "",
        ] {
            assert!(endpoint(&url, bad).is_err());
        }
    }

    #[cfg(feature = "hybrid-channel")]
    fn test_authority() -> rcgen::CertificateParams {
        let mut ca = rcgen::CertificateParams::default();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        ca.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        ca
    }

    #[cfg(feature = "hybrid-channel")]
    #[test]
    fn only_a_valid_self_signed_ml_dsa_authority_is_accepted() -> Result<()> {
        use zeroize::Zeroizing;
        let key = Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87)?);
        let valid = test_authority().self_signed(&*key)?;
        validate_authority(valid.der())?;
        let mut altered = valid.der().to_vec();
        *altered.last_mut().unwrap() ^= 1;
        assert!(validate_authority(&altered).is_err());
        assert!(
            enrollment(
                rustls::crypto::aws_lc_rs::default_provider(),
                altered.into()
            )
            .is_err()
        );
        let mut trailing = valid.der().to_vec();
        trailing.push(0);
        assert!(validate_authority(&trailing).is_err());
        let mut wrong_usage = test_authority();
        wrong_usage.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        let mut expired = test_authority();
        expired.not_after = rcgen::date_time_ymd(2001, 1, 1);
        let mut future = test_authority();
        future.not_before = rcgen::date_time_ymd(2099, 1, 1);
        for invalid in [
            rcgen::CertificateParams::default(),
            wrong_usage,
            expired,
            future,
        ] {
            assert!(validate_authority(invalid.self_signed(&*key)?.der()).is_err());
        }
        let classic = Zeroizing::new(rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519)?);
        assert!(validate_authority(test_authority().self_signed(&*classic)?.der()).is_err());
        Ok(())
    }

    #[cfg(feature = "hybrid-channel")]
    #[test]
    fn certificate_must_match_the_local_device_key_before_connecting() -> Result<()> {
        use rustls::pki_types::PrivatePkcs8KeyDer;
        use zeroize::Zeroizing;
        let generate = || rcgen::KeyPair::generate_for(&rcgen::PKCS_ML_DSA_87).map(Zeroizing::new);
        let first = generate()?;
        let other = generate()?;
        let authority = test_authority().self_signed(&*generate()?)?;
        let cert = rcgen::CertificateParams::default().self_signed(&*first)?;
        let build = |key: &rcgen::KeyPair| {
            operational(
                rustls::crypto::aws_lc_rs::default_provider(),
                authority.der().clone(),
                DeviceIdentity {
                    certificate: cert.der().clone(),
                    key: PrivatePkcs8KeyDer::from(key.serialize_der()).into(),
                },
            )
        };
        build(&first)?;
        let error = build(&other).expect_err("certificate from a different CSR accepted");
        assert!(matches!(
            error.downcast_ref::<rustls::Error>(),
            Some(rustls::Error::InconsistentKeys(
                rustls::InconsistentKeys::KeyMismatch
            ))
        ));
        Ok(())
    }

    #[test]
    fn classical_provider_cannot_silently_substitute_x25519() {
        let provider = rustls::crypto::ring::default_provider();
        assert!(matches!(restrict(provider), Err(e) if e.to_string() == "hybrid-v1 unavailable"));
    }
}
