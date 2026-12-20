//! UTC timestamps shared by REST, persistent records and signed audit events.
//! The number of fractional digits is part of the signed byte representation.
use serde::{Deserialize, Deserializer, Serializer};
use time::{format_description::well_known::Rfc3339, OffsetDateTime, UtcOffset};

fn format_utc(value: OffsetDateTime, fixed_nanos: bool) -> String {
    let utc = value.to_offset(UtcOffset::UTC);
    let nanos = utc.nanosecond();
    let prefix = format!(
        "{}T{:02}:{:02}:{:02}",
        utc.date(),
        utc.hour(),
        utc.minute(),
        utc.second()
    );
    if fixed_nanos {
        format!("{prefix}.{nanos:09}Z")
    } else if nanos == 0 {
        format!("{prefix}Z")
    } else if nanos.is_multiple_of(1_000_000) {
        format!("{prefix}.{:03}Z", utc.millisecond())
    } else if nanos.is_multiple_of(1_000) {
        format!("{prefix}.{:06}Z", utc.microsecond())
    } else {
        format!("{prefix}.{nanos:09}Z")
    }
}

/// Fixed-width text preserves chronological ordering in SQLite.
pub fn format_nanos(value: OffsetDateTime) -> String {
    format_utc(value, true)
}

pub fn serialize<S: Serializer>(value: &OffsetDateTime, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(&format_utc(*value, false))
}

/// Normalize external timestamps without overflowing at the edge of the UTC range.
pub fn parse(raw: &str) -> Result<OffsetDateTime, &'static str> {
    OffsetDateTime::parse(raw, &Rfc3339)
        .map_err(|_| "invalid RFC3339 timestamp")?
        .checked_to_offset(UtcOffset::UTC)
        .ok_or("timestamp outside UTC range")
}

pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<OffsetDateTime, D::Error> {
    parse(&String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
}

pub mod option {
    use super::*;

    pub fn serialize<S: Serializer>(
        value: &Option<OffsetDateTime>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match value {
            Some(dt) => serializer.serialize_some(&format_utc(*dt, false)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<OffsetDateTime>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .as_deref()
            .map(parse)
            .transpose()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reject_out_of_range_utc() {
        assert!(parse("9999-12-31T23:59:59-08:00").is_err());
    }

    #[test]
    fn legacy_json_precision_and_sqlite_sort_order() {
        let mut last = String::new();
        for fraction in [
            "",
            ".000000010",
            ".000010",
            ".010",
            ".120",
            ".123400",
            ".123456700",
        ] {
            let legacy = format!("2026-01-01T00:00:00{fraction}Z");
            let dt = parse(&legacy).unwrap();
            assert_eq!(format_utc(dt, false), legacy);
            let sqlite = format_nanos(dt);
            assert_eq!(sqlite.len(), 30);
            assert!(sqlite > last);
            assert_eq!(parse(&sqlite).unwrap(), dt);
            last = sqlite;
        }
        assert_eq!(
            format_nanos(parse("2025-12-31T18:00:00-06:00").unwrap()),
            "2026-01-01T00:00:00.000000000Z"
        );
    }
}
