use serde::{Deserialize, Deserializer, de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor}};
use serde_json::value::RawValue;
use std::{collections::BTreeSet, fmt};

/// Read-only data for a compiled validator. Objects have unique decoded keys;
/// numbers retain their exact JSON token, with no floating-point conversion.
pub enum JsonData {
    Object(Vec<(String, JsonData)>),
    Array(Vec<JsonData>),
    Text(String),
    Number(String),
    Boolean(bool),
    Null,
}
impl JsonData {
    pub fn object(&self) -> Option<&[(String, JsonData)]> { if let Self::Object(v) = self { Some(v) } else { None } }
    pub fn array(&self) -> Option<&[JsonData]> { if let Self::Array(v) = self { Some(v) } else { None } }
    pub fn text(&self) -> Option<&str> { if let Self::Text(v) = self { Some(v) } else { None } }
    pub fn number(&self) -> Option<&str> { if let Self::Number(v) = self { Some(v) } else { None } }
    pub fn get(&self, name: &str) -> Option<&JsonData> { self.object()?.iter().find(|(key, _)| key == name).map(|(_, value)| value) }
}

struct Seed<'a> {
    texts: &'a mut Vec<String>, nodes: &'a mut usize, bytes: &'a mut usize, depth: usize,
}
impl<'de> DeserializeSeed<'de> for Seed<'_> {
    type Value = JsonData;
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<JsonData, D::Error> {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        decode(raw.get(), self.texts, self.nodes, self.bytes, self.depth).map_err(|_| de::Error::custom("invalid inspected data"))
    }
}
impl<'de> Visitor<'de> for Seed<'_> {
    type Value = JsonData;
    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result { f.write_str("bounded inspected JSON data") }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<JsonData, A::Error> {
        let mut seen = BTreeSet::new(); let mut fields = Vec::new();
        while let Some(key) = map.next_key::<String>()? {
            if seen.len() == 64 || !seen.insert(key.clone()) { return Err(de::Error::custom("duplicate or excessive data fields")); }
            super::json::push_text(self.texts, self.bytes, key.clone()).map_err(|_| de::Error::custom("data key limit"))?;
            let value = map.next_value_seed(Seed { texts: self.texts, nodes: self.nodes, bytes: self.bytes, depth: self.depth + 1 })?;
            fields.push((key, value));
        }
        Ok(JsonData::Object(fields))
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<JsonData, A::Error> {
        let mut items = Vec::new();
        while let Some(value) = seq.next_element_seed(Seed { texts: self.texts, nodes: self.nodes, bytes: self.bytes, depth: self.depth + 1 })? {
            if items.len() == 2048 { return Err(de::Error::custom("data array limit")); }
            items.push(value);
        }
        Ok(JsonData::Array(items))
    }
}

pub(crate) fn decode(raw: &str, texts: &mut Vec<String>, nodes: &mut usize, bytes: &mut usize, depth: usize) -> Result<JsonData, ()> {
    *nodes = nodes.checked_add(1).ok_or(())?;
    if *nodes > 16384 || depth > 32 { return Err(()); }
    let raw = raw.trim();
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = match raw.as_bytes().first().ok_or(())? {
        b'{' => deserializer.deserialize_map(Seed { texts, nodes, bytes, depth }).map_err(|_| ())?,
        b'[' => deserializer.deserialize_seq(Seed { texts, nodes, bytes, depth }).map_err(|_| ())?,
        b'"' => {
            let value = String::deserialize(&mut deserializer).map_err(|_| ())?;
            super::json::push_text(texts, bytes, value.clone())?;
            JsonData::Text(value)
        }
        b't' | b'f' => JsonData::Boolean(bool::deserialize(&mut deserializer).map_err(|_| ())?),
        b'n' => { <()>::deserialize(&mut deserializer).map_err(|_| ())?; JsonData::Null }
        _ => {
            let token = Box::<RawValue>::deserialize(&mut deserializer).map_err(|_| ())?;
            let token = token.get();
            if !token.as_bytes().first().is_some_and(|byte| byte.is_ascii_digit() || *byte == b'-') { return Err(()); }
            // Alternative views cannot be independent DLP occurrences: doing
            // so changes matches.minimum and its negation. Until the engine has
            // an occurrence-preserving view mapping, admit one canonical token.
            if decimal(token)? != token { return Err(()); }
            super::json::push_text(texts, bytes, token.into())?;
            JsonData::Number(token.into())
        }
    };
    deserializer.end().map_err(|_| ())?;
    Ok(value)
}

// Exact bounded decimal expansion makes exponent/zero aliases inspectable too.
// It never changes the outgoing number or interprets it as floating point.
fn decimal(raw: &str) -> Result<String, ()> {
    if raw.len() > 4096 { return Err(()); }
    let negative = raw.starts_with('-');
    let unsigned = raw.strip_prefix('-').unwrap_or(raw);
    let (mantissa, exponent) = unsigned.split_once(['e', 'E']).unwrap_or((unsigned, "0"));
    let exponent = exponent.parse::<i32>().map_err(|_| ())?;
    if !(-4096..=4096).contains(&exponent) { return Err(()); }
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let mut digits = String::with_capacity(whole.len() + fraction.len());
    digits.push_str(whole); digits.push_str(fraction);
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) || digits.is_empty() { return Err(()); }
    if digits.bytes().all(|byte| byte == b'0') { return Ok("0".into()); }
    let point = i32::try_from(whole.len()).map_err(|_| ())?.checked_add(exponent).ok_or(())?;
    if !(-4096..=4096).contains(&point) { return Err(()); }
    let mut value = if point <= 0 {
        format!("0.{}{}", "0".repeat((-point) as usize), digits)
    } else if point as usize >= digits.len() {
        format!("{}{}", digits, "0".repeat(point as usize - digits.len()))
    } else {
        let point = point as usize;
        format!("{}.{}", &digits[..point], &digits[point..])
    };
    if value.contains('.') { value = value.trim_end_matches('0').trim_end_matches('.').into(); }
    value = value.trim_start_matches('0').into();
    if value.starts_with('.') { value.insert(0, '0'); }
    if value.is_empty() { value.push('0'); }
    if negative && value != "0" { value.insert(0, '-'); }
    if value.len() > 8192 { return Err(()); }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn data_decimal_expansion_preserves_precision_without_float_or_unbounded_exponents() {
        for (input, expected) in [("1e6", "1000000"), ("1.2300e2", "123"), ("-0", "0"),
            ("0.00100", "0.001"), ("-1.25e-2", "-0.0125"), ("12345678901234567890", "12345678901234567890"),
            ("0e4096", "0"), ("100e-2", "1")] {
            assert_eq!(decimal(input).unwrap(), expected);
        }
        for input in ["1e99999999999", "1e4097", "1e-4097"] { assert!(decimal(input).is_err(), "{input}"); }
    }
}
