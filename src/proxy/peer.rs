//! Installation-pinned requirements for the local macOS helper.
//! Construction checks syntax, not installation authority or a code signature.
use sha2::{Digest, Sha256};

#[derive(Debug, PartialEq, Eq)]
pub enum PeerError { Policy, Expired, KernelPeer, Account, Requirement, Signature, SigningInformation, Hardening, Version, Changed, Worker }

pub struct MacPeerPolicy {
    team: String,
    identifier: String,
    hashes: Vec<[u8; 20]>,
}

impl MacPeerPolicy {
    pub(super) fn worker_parts(&self) -> (&str,&str,&[[u8;20]]) { (&self.team,&self.identifier,&self.hashes) }
    /// Supply these from the protected, verified installation manifest. Values
    /// from a page, caller request or a discovered executable are not authority.
    pub fn new(team: &str, identifier: &str, mut qualified_cdhashes: Vec<[u8; 20]>) -> Result<Self, PeerError> {
        if team.len() != 10 || !team.bytes().all(|c| c.is_ascii_uppercase() || c.is_ascii_digit())
            || !(3..=255).contains(&identifier.len()) || !identifier.contains('.')
            || identifier.split('.').any(|label| label.is_empty() || label.len() > 63
                || !label.as_bytes()[0].is_ascii_alphabetic()
                || !label.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
            || !(1..=4).contains(&qualified_cdhashes.len()) || qualified_cdhashes.contains(&[0; 20])
        { return Err(PeerError::Policy); }
        qualified_cdhashes.sort_unstable();
        if qualified_cdhashes.windows(2).any(|pair| pair[0] == pair[1]) { return Err(PeerError::Policy); }
        Ok(Self { team: team.into(), identifier: identifier.into(), hashes: qualified_cdhashes })
    }

    pub(crate) fn requirement(&self) -> String {
        // Fixed grammar and quoted values that cannot contain requirement syntax.
        // The certificate extensions select Developer ID Application, not ad-hoc
        // or local development signing with the same claimed identifier.
        format!("anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and certificate leaf[field.1.2.840.113635.100.6.1.13] exists and certificate leaf[subject.OU] = \"{}\" and identifier \"{}\"", self.team, self.identifier)
    }

    /// For the XPC runtime's incoming-message check. This is a requirement,
    /// never an observation or permission to send private data: authenticate an
    /// empty handshake reply and its kernel account first. The pins also bind
    /// the qualified CodeDirectory flags/entitlements of the installed release.
    pub(crate) fn message_requirement(&self)->String{
        use std::fmt::Write;
        let mut hashes=String::new();
        for (index,hash) in self.hashes.iter().enumerate(){
            if index!=0{hashes.push_str(" or ");}
            hashes.push_str("cdhash H\"");
            for byte in hash{let _=write!(hashes,"{byte:02x}");}
            hashes.push('"');
        }
        format!("({}) and ({hashes})",self.requirement())
    }

    pub(crate) fn admits(&self, flags: u32, cdhash: &[u8; 20]) -> Result<(), PeerError> {
        // Public SecCodeSignatureFlags: hardened runtime + library validation.
        if flags & 0x12000 != 0x12000 || flags & 0x0002 != 0 { return Err(PeerError::Hardening); }
        if !self.hashes.contains(cdhash) { return Err(PeerError::Version); }
        Ok(())
    }

    pub(crate) fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"milvago.proxy.macos.requirement.v1\0");
        hash.update(self.requirement().as_bytes());
        hash.update([0]);
        for cdhash in &self.hashes { hash.update(cdhash); }
        hash.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn policy() -> MacPeerPolicy { MacPeerPolicy::new("AAAAAAAAAA", "test.synthetic.helper", vec![[7;20]]).unwrap() }

    #[test]
    fn proxy_peer_message_requirement_keeps_identity_outside_every_version_alternative(){
        let value=MacPeerPolicy::new("AAAAAAAAAA","test.synthetic.helper",vec![[8;20],[7;20]]).unwrap();
        let requirement=value.message_requirement();
        assert!(requirement.starts_with(&format!("({}) and (cdhash H\"",value.requirement())));
        assert!(requirement.ends_with("\")"));
        assert_eq!(requirement.matches(" or ").count(),1);
        assert!(requirement.contains(&format!("cdhash H\"{}\" or cdhash H\"{}\"","07".repeat(20),"08".repeat(20))));
        assert!(!requirement.contains(" or true"));
    }

    #[test]
    fn proxy_peer_message_requirement_is_canonical_bounded_and_version_sensitive(){
        let a=MacPeerPolicy::new("AAAAAAAAAA","test.synthetic.helper",vec![[1;20],[4;20],[2;20],[3;20]]).unwrap();
        let b=MacPeerPolicy::new("AAAAAAAAAA","test.synthetic.helper",vec![[4;20],[3;20],[2;20],[1;20]]).unwrap();
        assert_eq!(a.message_requirement(),b.message_requirement());
        assert_eq!(a.message_requirement().matches("cdhash H\"").count(),4);
        assert_ne!(a.message_requirement(),policy().message_requirement());
        let identifier=format!("{}.{}.{}.{}","a".repeat(63),"b".repeat(63),"c".repeat(63),"d".repeat(63));
        let maximum=MacPeerPolicy::new("AAAAAAAAAA",&identifier,vec![[1;20],[2;20],[3;20],[4;20]]).unwrap().message_requirement();
        assert!(maximum.len()<1024);assert!(maximum.is_ascii());assert!(!maximum.as_bytes().contains(&0));
    }

    #[test]
    fn proxy_peer_policy_refuses_requirement_injection_and_non_ascii() {
        for team in ["", "AAAAAAAAA", "AAAAAAAAAAA", "aaaaaaaaaa", "AAAAA\"AAAA", "AA\0AAAAAAA", "ééééé"] {
            assert!(MacPeerPolicy::new(team, "test.synthetic.helper", vec![[7;20]]).is_err());
        }
        for identifier in ["", "single", ".test.helper", "test..helper", "test.helper.", "test.1helper", "test.helper\" or true", "test.helper\0", "test.é", "test.helper/child"] {
            assert!(MacPeerPolicy::new("AAAAAAAAAA", identifier, vec![[7;20]]).is_err());
        }
        assert!(MacPeerPolicy::new("AAAAAAAAAA", &format!("test.{}", "a".repeat(64)), vec![[7;20]]).is_err());
        assert!(MacPeerPolicy::new("AAAAAAAAAA", &format!("test.{}", "a.".repeat(128)), vec![[7;20]]).is_err());
    }

    #[test]
    fn proxy_peer_policy_requires_bounded_exact_version_pins() {
        for pins in [vec![], vec![[0;20]], vec![[7;20],[7;20]], vec![[1;20],[2;20],[3;20],[4;20],[5;20]]] {
            assert!(MacPeerPolicy::new("AAAAAAAAAA", "test.synthetic.helper", pins).is_err());
        }
        assert_eq!(policy().admits(0x12000, &[8;20]), Err(PeerError::Version));
        assert_eq!(policy().admits(0x12000, &[7;20]), Ok(()));
    }

    #[test]
    fn proxy_peer_policy_refuses_adhoc_and_missing_runtime_guards() {
        for flags in [0, 0x10000, 0x2000, 0x12002, u32::MAX] {
            assert_eq!(policy().admits(flags, &[7;20]), Err(PeerError::Hardening));
        }
    }

    #[test]
    fn proxy_peer_policy_digest_binds_identity_and_all_qualified_versions() {
        let first = policy().digest();
        assert_ne!(first, MacPeerPolicy::new("BBBBBBBBBB", "test.synthetic.helper", vec![[7;20]]).unwrap().digest());
        assert_ne!(first, MacPeerPolicy::new("AAAAAAAAAA", "test.synthetic.other", vec![[7;20]]).unwrap().digest());
        assert_ne!(first, MacPeerPolicy::new("AAAAAAAAAA", "test.synthetic.helper", vec![[8;20]]).unwrap().digest());
        let ordered = MacPeerPolicy::new("AAAAAAAAAA", "test.synthetic.helper", vec![[7;20],[8;20]]).unwrap().digest();
        assert_ne!(first, ordered);
        assert_eq!(ordered, MacPeerPolicy::new("AAAAAAAAAA", "test.synthetic.helper", vec![[8;20],[7;20]]).unwrap().digest());
        assert!(!policy().requirement().contains(" or "));
    }
}
