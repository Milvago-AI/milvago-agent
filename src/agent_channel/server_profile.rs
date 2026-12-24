//! Apply Milvago's certificate profile in addition to normal WebPKI verification.
use rustls::{
    CertificateError, DigitallySignedStruct, Error, SignatureScheme,
    client::{
        WebPkiServerVerifier,
        danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
    },
    pki_types::{CertificateDer, ServerName, UnixTime},
};
use std::{ops::Range, sync::Arc};

#[derive(Debug)]
pub(super) struct ServerProfile {
    pub(super) webpki: Arc<WebPkiServerVerifier>,
    pub(super) validity: Range<i64>,
}

impl ServerCertVerifier for ServerProfile {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        // Keep the original chain, SAN, validity and signature checks authoritative.
        let verified = self.webpki.verify_server_cert(
            end_entity,
            intermediates,
            server_name,
            ocsp_response,
            now,
        )?;
        // WebPKI trust anchors do not retain the root certificate's validity.
        // Use the handshake clock even if this ClientConfig has been cached.
        let seconds = i64::try_from(now.as_secs()).map_err(|_| Error::FailedToGetCurrentTime)?;
        if seconds < self.validity.start {
            return Err(CertificateError::NotValidYet.into());
        }
        if seconds >= self.validity.end {
            return Err(CertificateError::Expired.into());
        }
        let (tail, cert) = x509_parser::parse_x509_certificate(end_entity.as_ref())
            .map_err(|_| CertificateError::BadEncoding)?;
        let signing = cert
            .key_usage()
            .map_err(|_| CertificateError::BadEncoding)?
            .is_some_and(|usage| usage.value.digital_signature());
        let server_only = cert
            .extended_key_usage()
            .map_err(|_| CertificateError::BadEncoding)?
            .is_some_and(|usage| {
                let eku = usage.value;
                eku.server_auth
                    && !eku.any
                    && !eku.client_auth
                    && !eku.code_signing
                    && !eku.email_protection
                    && !eku.time_stamping
                    && !eku.ocsp_signing
                    && eku.other.is_empty()
            });
        if !tail.is_empty() || !signing || !server_only {
            return Err(CertificateError::ApplicationVerificationFailure.into());
        }
        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls12_signature(message, cert, dss)
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        self.webpki.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.webpki.supported_verify_schemes()
    }
}
