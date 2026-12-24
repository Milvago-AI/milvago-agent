//! Readiness acknowledgements received with a kernel Mach audit trailer.
//! Native process identity and installed signature checks precede admission.
use super::mach::{Error, HEADER_BYTES, RECEIVE_WORDS, SEND_ONCE, AUDIT_BYTES};
use serde_json::Value;

pub(super) fn ready(value: &Value) -> bool {
    crate::health::matches(value, crate::extension_update::EDITION, env!("CARGO_PKG_VERSION"))
        && value["enrollment"] == "enrolled"
}

// This timeout belongs to one idle receive slice. The next slice starts only
// after the server checks its stop flags. Request and reply deadlines stay fixed.
pub(super) fn poll_result<T>(received: Result<Option<T>, Error>) -> Result<Option<T>, Error> {
    match received {
        Err(Error::Expired | Error::Packet | Error::Kernel(0x10004004)) => Ok(None),
        result => result,
    }
}

// The native receiver supplies these words only after a successful receive.
// This portable decoder validates framing and correlation, not provenance.
fn envelope(words: &[u32], port: u32, bits: u32) -> Result<[u32; 8], Error> {
    if words.len() != RECEIVE_WORDS || matches!(port, 0 | u32::MAX)
        || words[0] != bits || words[1] != HEADER_BYTES as u32
        || words[3] != port || words[4] != 0
        || words[6] != 0 || words[7] != AUDIT_BYTES as u32
    {
        return Err(Error::Packet);
    }
    let mut audit = [0; 8];
    audit.copy_from_slice(&words[11..19]);
    if audit == [0; 8] || audit == [u32::MAX; 8] { return Err(Error::Packet); }
    Ok(audit)
}

pub(super) fn acknowledgement(words: &[u32], port: u32, id: u32) -> Result<[u32; 8], Error> {
    let audit = envelope(words, port, SEND_ONCE << 8)?;
    if words[2] != 0 || words[5] != id || !(1..=i32::MAX as u32).contains(&id) { return Err(Error::Packet); }
    Ok(audit)
}

pub(super) fn private_grant(words: &[u32], port: u32, id: u32) -> Result<(u32, [u32; 8]), Error> {
    let audit = envelope(words, port, 17 | (SEND_ONCE << 8))?;
    if matches!(words[2], 0 | u32::MAX) || words[5] != id || !(1..=i32::MAX as u32).contains(&id) {
        return Err(Error::Packet);
    }
    Ok((words[2], audit))
}

pub(super) fn digest_word(words: &[u32], port: u32, sender: [u32; 8]) -> Result<u32, Error> {
    let audit = envelope(words, port, 17 << 8)?;
    if words[2] != 0 || audit != sender { return Err(Error::Packet); }
    Ok(words[5])
}

pub(crate) fn installed_home(home: &std::path::Path) -> bool {
    home == std::path::Path::new("/Library/Application Support/Milvago")
        .join(crate::extension_update::EDITION).join("state")
}

#[cfg(target_os = "macos")]
pub(crate) fn start(
    home: std::path::PathBuf,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handler: std::sync::Arc<crate::ipc::Handler>,
) -> crate::Result<super::mach::native::health::Server> {
    super::mach::native::health::Server::start(home, stop, handler)
}

#[cfg(target_os = "macos")]
pub(super) fn probe(pins: &super::runtime::ClientPins, uid: u32, facts: [u8; 32], deadline: std::time::Instant) -> crate::Result<[u8; 32]> {
    super::mach::native::health::probe(pins, uid, facts, deadline)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn packet() -> [u32; RECEIVE_WORDS] {
        let mut words = [0; RECEIVE_WORDS];
        words[..8].copy_from_slice(&[SEND_ONCE << 8, HEADER_BYTES as u32, 0, 41, 0, 7, 0, AUDIT_BYTES as u32]);
        words[11..19].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        words
    }

    #[test]
    fn service_check_health_requires_enrollment_and_exact_release() {
        let healthy = json!({"ok":true, "ready":true, "edition":crate::extension_update::EDITION,
            "version":env!("CARGO_PKG_VERSION"), "enrollment":"enrolled"});
        assert!(ready(&healthy));
        for (key, value) in [("ok", json!(false)), ("ready", json!(false)), ("edition", json!("other")),
            ("version", json!("0.0.0")), ("enrollment", json!("pending")), ("enrollment", json!(["enrolled"]))]
        {
            let mut changed = healthy.clone();
            changed[key] = value;
            assert!(!ready(&changed));
        }
        for value in [Value::Null, json!([]), json!("image/png")] { assert!(!ready(&value)); }
    }

    #[test]
    fn service_check_health_reply_requires_exact_envelope_and_correlation() {
        assert_eq!(acknowledgement(&packet(), 41, 7).unwrap(), [1, 2, 3, 4, 5, 6, 7, 8]);
        for index in 0..8 {
            let mut words = packet();
            words[index] ^= 1;
            assert!(acknowledgement(&words, 41, 7).is_err());
        }
        for port in [0, 42, u32::MAX] { assert!(acknowledgement(&packet(), port, 7).is_err()); }
        for id in [0, 8, u32::MAX] { assert!(acknowledgement(&packet(), 41, id).is_err()); }
        assert!(acknowledgement(&packet()[..RECEIVE_WORDS - 1], 41, 7).is_err());
        let mut oversized = packet().to_vec();
        oversized.push(0);
        assert!(acknowledgement(&oversized, 41, 7).is_err());
    }

    #[test]
    fn service_check_health_reply_refuses_missing_audit_and_complex_rights() {
        for audit in [[0; 8], [u32::MAX; 8]] {
            let mut words = packet();
            words[11..19].copy_from_slice(&audit);
            assert!(acknowledgement(&words, 41, 7).is_err());
        }
        let mut words = packet();
        words[0] |= 0x8000_0000;
        assert!(acknowledgement(&words, 41, 7).is_err());
    }

    #[test]
    fn service_check_health_idle_timeout_preserves_service_and_terminal_errors() {
        for error in [Error::Expired, Error::Packet, Error::Kernel(0x10004004)] {
            assert_eq!(poll_result::<u32>(Err(error)), Ok(None));
        }
        for error in [Error::Closed, Error::OwnershipAmbiguous(7), Error::Kernel(17), Error::QueuedAfterDeadline] {
            assert!(poll_result::<u32>(Err(error)).is_err());
        }
        assert_eq!(poll_result(Ok(Some(7))), Ok(Some(7)));
        assert_eq!(poll_result::<u32>(Ok(None)), Ok(None));
    }

    #[test]
    fn service_check_health_private_grant_requires_one_owned_send_right() {
        let mut grant = packet();
        grant[0] |= 17;
        grant[2] = 79;
        assert_eq!(private_grant(&grant, 41, 7).unwrap().0, 79);
        for right in [0, u32::MAX] {
            grant[2] = right;
            assert!(private_grant(&grant, 41, 7).is_err());
        }
        assert!(private_grant(&packet(), 41, 7).is_err());
        grant[2] = 79;
        grant[0] |= 0x8000_0000;
        assert!(private_grant(&grant, 41, 7).is_err());
    }

    #[test]
    fn service_check_health_digest_words_retain_all_bits_and_original_sender() {
        let mut word = packet();
        word[0] = 17 << 8;
        let sender = [1, 2, 3, 4, 5, 6, 7, 8];
        for value in [0, 1, i32::MAX as u32, 0x8000_0000, u32::MAX] {
            word[5] = value;
            assert_eq!(digest_word(&word, 41, sender).unwrap(), value);
            let mut other = sender;
            other[7] ^= 1;
            assert!(digest_word(&word, 41, other).is_err());
        }
        word[2] = 79;
        assert!(digest_word(&word, 41, sender).is_err());
    }

    #[test]
    fn service_check_health_home_binds_the_installed_state_path() {
        let home = std::path::Path::new("/Library/Application Support/Milvago").join(crate::extension_update::EDITION).join("state");
        assert!(installed_home(&home));
        for path in [home.join(".."), home.join("other"), "state".into(), "/tmp/state".into(), "image/png".into()] {
            assert!(!installed_home(&path));
        }
    }

    #[test]
    fn service_check_health_protocol_phases_have_distinct_right_envelopes() {
        let acknowledgement = packet();
        let mut grant = packet();
        grant[0] |= 17;
        grant[2] = 79;
        let mut word = packet();
        word[0] = 17 << 8;
        let sender = [1, 2, 3, 4, 5, 6, 7, 8];
        assert!(super::acknowledgement(&grant, 41, 7).is_err());
        assert!(super::acknowledgement(&word, 41, 7).is_err());
        assert!(private_grant(&acknowledgement, 41, 7).is_err());
        assert!(private_grant(&word, 41, 7).is_err());
        assert!(digest_word(&acknowledgement, 41, sender).is_err());
        assert!(digest_word(&grant, 41, sender).is_err());
    }
}

// Only a dedicated private metadata inbox accepts an ordinary callback right.
// This exact header never accepts descriptors or out-of-line payloads.
pub(super) fn discovery_callback(words:&[u32],port:u32,id:u32,sender:[u32;8])->Result<u32,Error>{
    let audit=envelope(words,port,17|(17<<8))?;
    if audit!=sender||words[5]!=id||!(1..=i32::MAX as u32).contains(&id)||matches!(words[2],0|u32::MAX){return Err(Error::Packet);}Ok(words[2])
}
