#![cfg(feature = "hybrid-channel")]
// NIST ACVP-Server c719d09ba78c58c8a2083f0967c23fafb2e088bc, gen-val/json-files,
// sigGen-FIPS205 tcId 196 and sigGen-FIPS204 tcId 66, internalProjection.json.
// Only public keys, messages and signatures, pure external mode with empty context.
use base64::{Engine, engine::general_purpose::STANDARD};
use milvago_browser_agent::{policy_keys::PolicyKeys, signed_documents::PostQuantumVerifier};

#[test]
fn acvp_signatures_bind_message_and_key() {
    let inputs: std::collections::BTreeMap<String, [String; 3]> =
        serde_json::from_str(include_str!("fixtures/acvp-hybrid.json")).unwrap();
    let decode = |name: &str| inputs[name].each_ref().map(|s| STANDARD.decode(s).unwrap());
    let [slh, msg, mut sig] = decode("SLH-DSA");
    let [ml, proof, mut short] = decode("ML-DSA");
    let keys =
        PolicyKeys::from_raw(slh.as_slice().try_into().unwrap(), ml.try_into().unwrap()).unwrap();
    let verify = |m: &[u8], s: &[u8]| keys.verify_slh_sha2_256s(m, s.try_into().unwrap());
    let attest = |m: &[u8], s: &[u8]| keys.verify_ml_dsa_87(m, s.try_into().unwrap());
    verify(&msg, &sig).unwrap();
    attest(&proof, &short).unwrap();
    assert!(verify(&proof, &sig).is_err());
    assert!(attest(&msg, &short).is_err());
    sig[0] ^= 1;
    short[0] ^= 1;
    assert!(verify(&msg, &sig).is_err());
    assert!(attest(&proof, &short).is_err());
}
