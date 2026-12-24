//! Markers that stay unique through a conversation, so that the browser can show the
//! person the value an answer's marker stands for. The values go back to the caller on
//! the local channel only: they enter neither an `Inspection` nor anything recorded.
use crate::{Inspection, Result, TEXT_LIMIT};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_KNOWN: usize = 128;
/// Markers handed back at most: the local channel is bounded. The caller then treats
/// its knowledge of the conversation as partial.
const MAX_MASKED: usize = 128;
/// A longer value keeps its marker but is never handed back.
const MAX_VALUE: usize = 512;

/// Where a marker sits in the masked text, and what it covers in the original.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mask { pub start: usize, pub end: usize, pub source_start: usize, pub source_end: usize, pub label: String }

/// The markers this conversation already used: the marker, and its value's SHA-256
/// (empty when the marker is only reserved).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Restoration {
    pub known: Vec<(String, String)>,
    /// First number to use when earlier markers of the conversation may be unknown.
    #[serde(default)]
    pub from: u32,
}
#[derive(Clone, Serialize, PartialEq, Eq)]
pub struct Masked { pub token: String, #[serde(skip_serializing_if = "Option::is_none")] pub value: Option<String> }

impl Restoration {
    pub fn valid(&self) -> bool {
        self.from <= 1_000_000 && self.known.len() <= MAX_KNOWN && self.known.iter().all(|(token, digest)| {
            token.len() <= 160 && token.starts_with('[') && token.ends_with(']')
                && (digest.is_empty() || digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        })
    }
}

fn carries(token: &str, label: &str) -> bool {
    token.strip_prefix('[').and_then(|t| t.strip_suffix(']')).and_then(|t| t.strip_prefix(label))
        .is_some_and(|number| number.bytes().all(|b| b.is_ascii_digit()))
}

/// Renumbers the markers of `inspection`, made from `original`. The same value keeps its
/// marker; another value never takes one already used, nor one typed in this very text.
pub fn renumber(original: &str, inspection: &mut Inspection, restoration: &Restoration, digest: impl Fn(&[u8]) -> String) -> Result<Vec<Masked>> {
    if !restoration.valid() { return Err("invalid restoration context".into()); }
    let masks = std::mem::take(&mut inspection.masks);
    if masks.is_empty() || !matches!(inspection.action.as_str(), "observe" | "review") { return Ok(vec![]); }
    let mut taken: BTreeSet<String> = restoration.known.iter().map(|(token, _)| token.clone()).collect();
    let mut values: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for mask in &masks { values.entry(&mask.label).or_default().insert(&original[mask.source_start..mask.source_end]); }
    let (mut given, mut out): (BTreeMap<(&str, &str), String>, Vec<Masked>) = (BTreeMap::new(), vec![]);
    // Per label, the next number to try: thousands of values must not start over each time.
    let mut next: BTreeMap<&str, u32> = BTreeMap::new();
    let (mut text, mut cursor) = (String::new(), 0);
    for mask in &masks {
        let (label, value) = (mask.label.as_str(), &original[mask.source_start..mask.source_end]);
        if !given.contains_key(&(label, value)) {
            let hash = digest(value.as_bytes());
            let known = restoration.known.iter().find(|(token, held)| *held == hash && carries(token, label)).map(|(token, _)| token.clone());
            let token = known.unwrap_or_else(|| {
                let plain = format!("[{label}]");
                let free = |token: &str| !taken.contains(token) && !original.contains(token);
                if restoration.from == 0 && values[label].len() == 1 && free(&plain) && !taken.iter().any(|token| carries(token, label)) { return plain; }
                let number = next.entry(label).or_insert(if restoration.from > 0 { restoration.from } else if taken.contains(&plain) { 2 } else { 1 });
                loop {
                    let token = format!("[{label}{number}]");
                    *number += 1;
                    if free(&token) { break token; }
                }
            });
            taken.insert(token.clone());
            if out.len() < MAX_MASKED { out.push(Masked { token: token.clone(), value: (value.len() <= MAX_VALUE).then(|| value.to_owned()) }); }
            given.insert((label, value), token);
        }
        text.push_str(&inspection.text[cursor..mask.start]);
        text.push_str(&given[&(label, value)]);
        cursor = mask.end;
    }
    text.push_str(&inspection.text[cursor..]);
    if text.len() > TEXT_LIMIT { return Err("text exceeds local inspection limit".into()); }
    inspection.text = text;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: &str = "FR76 3000 6000 0112 3456 7890 189";
    // The agent supplies SHA-256; any stable 64-digit name serves here.
    fn digest(value: &[u8]) -> String {
        let sum = value.iter().fold(7u64, |sum, b| sum.wrapping_mul(1_099_511_628_211) ^ u64::from(*b));
        format!("{sum:064x}")
    }
    const B: &str = "DE89 3704 0044 0532 0130 00";
    fn mask(text: &str, restoration: &Restoration) -> (String, Vec<Masked>) {
        let input = crate::InspectionInput {
            config: serde_json::json!({"privacy":{"enabled":true,"types":["iban"],"custom_rules":[]},"protection":{},"classification":{"browser":["iban"]}}),
            service: serde_json::json!({"id":"chatgpt","mode":"observe"}), text: text.into(), provider: "chatgpt.com".into(), upload: false, scope: "browser".into(),
        };
        let mut inspection = crate::inspect(&input).unwrap();
        let masked = renumber(text, &mut inspection, restoration, digest).unwrap();
        (inspection.text, masked)
    }
    fn known(masked: &[Masked]) -> Restoration {
        Restoration { known: masked.iter().map(|m| (m.token.clone(), digest(m.value.as_deref().unwrap().as_bytes()))).collect(), from: 0 }
    }
    #[test]
    fn a_marker_names_one_value_through_the_conversation() {
        let (text, first) = mask(&format!("Pay {A}."), &Restoration::default());
        assert_eq!(text, "Pay [IBAN].");
        assert_eq!(first[0].value.as_deref(), Some(A));
        let (text, second) = mask(&format!("Then {B}, not {A}."), &known(&first));
        assert_eq!(text, "Then [IBAN2], not [IBAN].");
        assert_eq!(second[0].value.as_deref(), Some(B));
    }
    #[test]
    fn two_values_at_once_keep_the_usual_numbers() {
        assert_eq!(mask(&format!("{A} {B} {A}"), &Restoration::default()).0, "[IBAN1] [IBAN2] [IBAN1]");
    }
    #[test]
    fn typed_reserved_or_forgotten_markers_are_never_reused() {
        assert_eq!(mask(&format!("[IBAN] and [IBAN1] {A}"), &Restoration::default()).0, "[IBAN] and [IBAN1] [IBAN2]");
        let reserved = Restoration { known: vec![("[IBAN]".into(), String::new())], from: 0 };
        assert_eq!(mask(A, &reserved).0, "[IBAN2]");
        assert_eq!(mask(A, &Restoration { known: vec![], from: 417 }).0, "[IBAN417]");
    }
    #[test]
    fn thousands_of_values_stay_distinct_bounded_and_fast() {
        let text = (0..4000).map(|n| n.to_string()).collect::<Vec<_>>().join(" ");
        let (mut masks, mut masked, mut start) = (vec![], String::new(), 0);
        for value in text.split(' ') {
            if start > 0 { masked.push(' '); }
            let at = masked.len();
            masked.push_str("[N]");
            masks.push(crate::restoration::Mask { start: at, end: masked.len(), source_start: start, source_end: start + value.len(), label: "N".into() });
            start += value.len() + 1;
        }
        let mut inspection: Inspection = serde_json::from_value(serde_json::json!({"ok":true,"action":"observe","text":masked,"labels":[],"reason":""})).unwrap();
        inspection.masks = masks;
        let begin = std::time::Instant::now();
        let out = renumber(&text, &mut inspection, &Restoration::default(), digest);
        assert!(begin.elapsed().as_secs() < 5);
        assert_eq!(out.unwrap().len(), MAX_MASKED);
        assert_eq!(inspection.text.split(' ').collect::<BTreeSet<_>>().len(), 4000);
    }
    #[test]
    fn an_oversized_or_malformed_context_is_refused() {
        for known in [vec![("[X]".into(), String::new()); MAX_KNOWN + 1], vec![("IBAN".into(), String::new())], vec![("[X]".into(), "not a digest".into())]] {
            assert!(!Restoration { known, from: 0 }.valid());
        }
        assert!(serde_json::from_str::<Restoration>(r#"{"known":[],"from":0,"value":"x"}"#).is_err());
    }
    #[test]
    fn positions_never_reach_the_serialized_inspection() {
        let input = crate::InspectionInput { config: serde_json::json!({"privacy":{"enabled":true,"types":["iban"]}}), service: serde_json::json!({}), text: A.into(), provider: "chatgpt.com".into(), upload: false, scope: "browser".into() };
        let inspection = crate::inspect(&input).unwrap();
        assert_eq!(inspection.masks.len(), 1);
        let raw = serde_json::to_string(&inspection).unwrap();
        assert!(!raw.contains("masks") && !raw.contains("3000"));
    }
}
