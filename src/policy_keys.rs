//! Native verification of provisioned policy keys. The document cannot choose
//! an algorithm, context string or key.
use crate::{Result, signed_documents::PostQuantumVerifier};
use slh_dsa::{Sha2_256s, Signature, VerifyingKey};

pub struct PolicyKeys {
    slh: VerifyingKey<Sha2_256s>,
    ml: [u8; 2592],
}

impl PolicyKeys {
    pub fn from_raw(slh: &[u8; 64], ml: [u8; 2592]) -> Result<Self> {
        Ok(Self {
            slh: VerifyingKey::<Sha2_256s>::try_from(slh.as_slice())
                .map_err(|_| "invalid SLH key")?,
            ml,
        })
    }
}
impl PostQuantumVerifier for PolicyKeys {
    fn verify_slh_sha2_256s(&self, message: &[u8], signature: &[u8; 29792]) -> Result<()> {
        let sig = Signature::<Sha2_256s>::try_from(signature.as_slice())
            .map_err(|_| "invalid SLH signature encoding")?;
        self.slh
            .try_verify_with_context(message, b"", &sig)
            .map_err(|_| "invalid SLH signature".into())
    }
    fn verify_ml_dsa_87(&self, message: &[u8], signature: &[u8; 4627]) -> Result<()> {
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let scheme = provider
            .signature_verification_algorithms
            .mapping
            .iter()
            .find(|(scheme, _)| *scheme == rustls::SignatureScheme::ML_DSA_87)
            .and_then(|(_, algorithms)| algorithms.first())
            .ok_or("ML-DSA-87 unavailable")?;
        scheme
            .verify_signature(&self.ml, message, signature)
            .map_err(|_| "invalid ML-DSA signature".into())
    }
}
