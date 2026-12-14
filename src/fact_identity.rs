use chrono::{DateTime, Utc};
use uuid::{NoContext, Timestamp, Uuid};

/// Create once, before durable custody. Retry paths must reuse the stored UUID.
pub(crate) fn new(at: DateTime<Utc>) -> crate::Result<Uuid> {
    let millis = at.timestamp_millis();
    if !(0..=0x0000_ffff_ffff_ffff).contains(&millis) {
        return Err("fact creation time outside UUIDv7 range".into());
    }
    Ok(Uuid::new_v7(Timestamp::from_unix(
        NoContext,
        at.timestamp() as u64,
        at.timestamp_subsec_nanos(),
    )))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn creation_time_is_preserved_at_millisecond_boundaries() {
        for millis in [0, 1, 1_645_557_742_000, 0x0000_ffff_ffff_ffff] {
            let at = DateTime::from_timestamp_millis(millis).unwrap();
            let id = new(at).unwrap();
            assert_eq!(id.get_version(), Some(uuid::Version::SortRand));
            assert_eq!(id.get_variant(), uuid::Variant::RFC4122);
            let (seconds, nanos) = id.get_timestamp().unwrap().to_unix();
            assert_eq!(seconds * 1000 + u64::from(nanos) / 1_000_000, millis as u64);
            assert_eq!(Uuid::parse_str(&id.to_string()).unwrap(), id);
        }
        let at = DateTime::from_timestamp(1_645_557_742, 123_999_999).unwrap();
        assert_eq!(new(at).unwrap().get_timestamp().unwrap().to_unix(), (1_645_557_742, 123_000_000));
    }

    #[test]
    fn invalid_clocks_are_refused_and_simultaneous_facts_are_distinct() {
        for millis in [-1, 0x0001_0000_0000_0000] {
            assert!(new(DateTime::from_timestamp_millis(millis).unwrap()).is_err());
        }
        assert!(new(DateTime::<Utc>::MIN_UTC).is_err());
        assert!(new(DateTime::<Utc>::MAX_UTC).is_err());
        let at = DateTime::from_timestamp_millis(1_645_557_742_123).unwrap();
        let ids: HashSet<_> = (0..4096).map(|_| new(at).unwrap()).collect();
        assert_eq!(ids.len(), 4096);
    }
}
