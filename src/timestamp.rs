//! UTC instants used by stored state and signed protocol documents.
//! Time arithmetic uses the time crate. The wire format always uses groups
//! of three fractional digits, so existing serialized payloads remain stable.
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::ops::{Add, Sub};
use time::{Duration, OffsetDateTime, UtcOffset, format_description::well_known::Rfc3339};

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    pub const MIN: Self = Self(time::PrimitiveDateTime::MIN.assume_utc());

    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    pub fn from_unix(seconds: i64, nanos: u32) -> Option<Self> {
        OffsetDateTime::from_unix_timestamp(seconds)
            .ok()?
            .replace_nanosecond(nanos)
            .ok()
            .map(Self)
    }

    pub fn from_millis(ms: i64) -> Option<Self> {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(ms) * 1_000_000)
            .ok()
            .map(Self)
    }

    pub fn timestamp(self) -> i64 {
        self.0.unix_timestamp()
    }
    pub fn timestamp_millis(self) -> i64 {
        self.0.unix_timestamp_nanos().div_euclid(1_000_000) as i64
    }

    pub fn timestamp_nanos_opt(self) -> Option<i64> {
        self.0.unix_timestamp_nanos().try_into().ok()
    }

    pub fn checked_sub(self, duration: Duration) -> Option<Self> {
        self.0.checked_sub(duration).map(Self)
    }

    pub fn checked_add(self, duration: Duration) -> Option<Self> {
        self.0.checked_add(duration).map(Self)
    }

    pub fn parse_rfc3339(value: &str) -> Result<Self, &'static str> {
        // Reject excess precision and leap-second normalization in signed data.
        let raw = value.as_bytes();
        if !(20..=35).contains(&raw.len())
            || !value.is_ascii()
            || raw.get(17..19) == Some(b"60")
            || (raw[19] == b'.' && raw[20..].iter().take_while(|b| b.is_ascii_digit()).count() > 9)
        {
            return Err("invalid RFC 3339 instant");
        }
        let utc = OffsetDateTime::parse(value, &Rfc3339)
            .ok()
            .and_then(|d| d.checked_to_offset(UtcOffset::UTC))
            .filter(|d| (0..=9999).contains(&d.year()))
            .ok_or("invalid RFC 3339 instant")?;
        Ok(Self(utc))
    }

    fn encode(self, digits: Option<usize>, suffix: &str) -> String {
        let t = self.0;
        let ns = t.nanosecond();
        let width = digits.unwrap_or_else(|| {
            if ns == 0 {
                0
            } else if ns.is_multiple_of(1_000_000) {
                3
            } else if ns.is_multiple_of(1_000) {
                6
            } else {
                9
            }
        });
        let mut text = format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            t.year(),
            t.month() as u8,
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        );
        if width > 0 {
            let frac = format!("{ns:09}");
            text.push('.');
            text.push_str(&frac[..width]);
        }
        text.push_str(suffix);
        text
    }
    pub fn rfc3339_seconds(self) -> String {
        self.encode(Some(0), "Z")
    }
    pub fn rfc3339_millis(self) -> String {
        self.encode(Some(3), "Z")
    }
    pub fn to_rfc3339(self) -> String {
        self.encode(None, "+00:00")
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        if !(0..=9999).contains(&self.0.year()) {
            return Err(serde::ser::Error::custom("timestamp outside wire range"));
        }
        s.serialize_str(&self.encode(None, "Z"))
    }
}
impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let value = String::deserialize(d)?;
        Self::parse_rfc3339(&value).map_err(serde::de::Error::custom)
    }
}
impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.encode(None, "Z"))
    }
}
impl Add<Duration> for Timestamp {
    type Output = Self;
    fn add(self, d: Duration) -> Self {
        Self(self.0 + d)
    }
}
impl Sub<Duration> for Timestamp {
    type Output = Self;
    fn sub(self, d: Duration) -> Self {
        Self(self.0 - d)
    }
}
impl Sub for Timestamp {
    type Output = Duration;
    fn sub(self, other: Self) -> Duration {
        self.0 - other.0
    }
}

impl std::ops::AddAssign<Duration> for Timestamp {
    fn add_assign(&mut self, rhs: Duration) {
        *self = *self + rhs;
    }
}
impl std::str::FromStr for Timestamp {
    type Err = &'static str;
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        Self::parse_rfc3339(value)
    }
}
impl From<Timestamp> for std::time::SystemTime {
    fn from(value: Timestamp) -> Self {
        value.0.into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn stable_wire_precision_and_offsets() {
        for suffix in [
            "",
            ".001",
            ".090",
            ".123400",
            ".123456",
            ".123456700",
            ".000000001",
        ] {
            let utc = format!("2024-02-29T23:59:59{suffix}Z");
            let offset = format!("2024-03-01T01:29:59{suffix}+01:30");
            let instant = Timestamp::parse_rfc3339(&offset).unwrap();
            assert_eq!(serde_json::to_value(instant).unwrap(), utc);
            assert_eq!(
                instant,
                serde_json::from_value(serde_json::json!(utc)).unwrap()
            );
            assert_eq!(instant.rfc3339_seconds(), "2024-02-29T23:59:59Z");
        }
        let t = Timestamp::from_millis(-1).unwrap();
        assert_eq!(t.timestamp(), -1);
        assert_eq!(t.timestamp_millis(), -1);
        assert_eq!(t.rfc3339_millis(), "1969-12-31T23:59:59.999Z");
        assert_eq!(t.to_rfc3339(), "1969-12-31T23:59:59.999+00:00");
    }
    #[test]
    fn reject_non_instants() {
        for s in [
            "",
            "image/png",
            "2023-02-29T00:00:00Z",
            "2024-01-01T00:00:00",
            "2024-01-01T23:59:60Z",
            "2024-01-01T00:00:00.1234567890Z",
            "9999-12-31T23:59:59-01:00",
        ] {
            assert!(Timestamp::parse_rfc3339(s).is_err(), "{s}");
        }
        assert!(Timestamp::from_unix(i64::MAX, 0).is_none());
        assert!(Timestamp::from_unix(0, 1_000_000_000).is_none());
        for text in ["{}", "null", "[]", "123", "true"] {
            assert!(serde_json::from_str::<Timestamp>(text).is_err());
        }
    }
}
