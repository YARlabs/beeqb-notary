//! The one time type of the protocol.
//!
//! Its text form is part of what is hashed and signed, so it must never change by a byte: RFC
//! 3339 in UTC with `Z`, and a fraction of 0, 3, 6 or 9 digits, whichever is the shortest that
//! loses nothing. `testdata/timestamps.json` holds the vectors every implementation is tested on.

use std::fmt;
use std::ops::{Add, AddAssign, Sub};
use std::str::FromStr;
use std::time::Duration;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use time::format_description::well_known::Rfc3339;
use time::{OffsetDateTime, UtcOffset};

use crate::error::CoreError;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[cfg_attr(feature = "sqlx", derive(sqlx::Type), sqlx(transparent))]
pub struct Timestamp(OffsetDateTime);

impl Timestamp {
    pub fn now() -> Self {
        Self(OffsetDateTime::now_utc())
    }

    pub fn from_unix(seconds: i64) -> Option<Self> {
        OffsetDateTime::from_unix_timestamp(seconds).ok().map(Self)
    }

    /// Whole seconds since 1970-01-01.
    pub fn unix(self) -> i64 {
        self.0.unix_timestamp()
    }

    /// What PostgreSQL keeps of it. Everything that is signed and then read back from the
    /// database is truncated first.
    pub fn trunc_micros(self) -> Self {
        let nanos = self.0.nanosecond() / 1000 * 1000;
        Self(self.0.replace_nanosecond(nanos).expect("below one second"))
    }

    /// Whole seconds from `earlier` to `self`, negative if it is the later one.
    pub fn seconds_since(self, earlier: Self) -> i64 {
        (self.0 - earlier.0).whole_seconds()
    }
}

impl Add<Duration> for Timestamp {
    type Output = Self;
    fn add(self, d: Duration) -> Self {
        Self(self.0 + d)
    }
}

impl AddAssign<Duration> for Timestamp {
    fn add_assign(&mut self, d: Duration) {
        *self = *self + d;
    }
}

impl Sub<Duration> for Timestamp {
    type Output = Self;
    fn sub(self, d: Duration) -> Self {
        Self(self.0 - d)
    }
}

impl fmt::Display for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let t = self.0;
        write!(
            f,
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            t.year(),
            u8::from(t.month()),
            t.day(),
            t.hour(),
            t.minute(),
            t.second()
        )?;
        match t.nanosecond() {
            0 => {}
            n if n % 1_000_000 == 0 => write!(f, ".{:03}", n / 1_000_000)?,
            n if n % 1000 == 0 => write!(f, ".{:06}", n / 1000)?,
            n => write!(f, ".{n:09}")?,
        }
        f.write_str("Z")
    }
}

impl fmt::Debug for Timestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

impl FromStr for Timestamp {
    type Err = CoreError;

    fn from_str(s: &str) -> Result<Self, CoreError> {
        let bad = || CoreError::InvalidTimestamp(s.to_string());
        let bytes = s.as_bytes();
        // The parser takes any separator, and turns a leap second into another instant.
        if !matches!(bytes.get(10), Some(b'T' | b't' | b' ')) || bytes.get(17) == Some(&b'6') {
            return Err(bad());
        }
        OffsetDateTime::parse(s, &Rfc3339)
            .ok()
            .and_then(|t| t.checked_to_offset(UtcOffset::UTC))
            .filter(|t| (0..=9999).contains(&t.year()))
            .map(Self)
            .ok_or_else(bad)
    }
}

impl Serialize for Timestamp {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Timestamp {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = std::borrow::Cow::<str>::deserialize(d)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn text_form_matches_the_shared_vectors() {
        let vectors: Vec<Value> =
            serde_json::from_str(include_str!("../../../testdata/timestamps.json")).unwrap();
        for v in vectors {
            let parsed: Option<Timestamp> = serde_json::from_value(v["input"].clone()).ok();
            assert_eq!(serde_json::to_value(parsed).unwrap(), v["canonical"], "{v}");
        }
    }

    #[test]
    fn arithmetic() {
        let t: Timestamp = "2026-12-12T12:00:00.123456789Z".parse().unwrap();
        assert_eq!(t.trunc_micros().to_string(), "2026-12-12T12:00:00.123456Z");
        assert_eq!((t + Duration::from_secs(90)).seconds_since(t), 90);
        assert_eq!((t - Duration::from_secs(90)).seconds_since(t), -90);
        assert_eq!(
            Timestamp::from_unix(t.unix()).unwrap().to_string(),
            "2026-12-12T12:00:00Z"
        );
    }
}
