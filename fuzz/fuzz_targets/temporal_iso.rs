//! The ISO-8601 oracle shared by the XLSX temporal fuzz targets (included
//! with `#[path]`, not a target itself): every temporal value the structure
//! walk emits must parse back as the strict ISO-8601 shape its kind promises,
//! with the canonical spelling, no space datetime separator, and no hour 24.
//!
//! `jiff` is the same calendar authority production renders through, declared
//! directly in `fuzz/Cargo.toml` (hand-synced to the root pin, the other
//! oracle dependencies' discipline): the check is an independent parse of the
//! emitted text, not a call back into the decoder.

use jiff::SignedDuration;
use jiff::civil::{Date, DateTime, Time};

/// Assert one emitted temporal value. `kind` is the payload's temporal
/// vocabulary (`date`, `datetime`, `time`, `duration`).
pub(crate) fn assert_strict_iso(kind: &str, value: &str) {
    match kind {
        "date" => {
            let date: Date = parse(value, kind);
            assert_eq!(
                date.to_string(),
                value,
                "date value {value:?} is not canonical ISO-8601"
            );
        }
        "datetime" => {
            assert_eq!(
                value.as_bytes().get(10),
                Some(&b'T'),
                "datetime value {value:?} lacks the strict ISO-8601 T separator"
            );
            let datetime: DateTime = parse(value, kind);
            assert_eq!(
                datetime.to_string(),
                value,
                "datetime value {value:?} is not canonical ISO-8601"
            );
        }
        "time" => {
            let time: Time = parse(value, kind);
            assert_eq!(
                time.to_string(),
                value,
                "time value {value:?} is not canonical ISO-8601"
            );
        }
        "duration" => {
            let duration: SignedDuration = parse(value, kind);
            assert_eq!(
                duration.to_string(),
                value,
                "duration value {value:?} is not canonical ISO-8601"
            );
        }
        other => panic!("{other:?} is not a temporal kind"),
    }
}

/// Parse `value` as `T`, failing the fuzz unit with the parser's own cause.
fn parse<T>(value: &str, kind: &str) -> T
where
    T: std::str::FromStr,
    T::Err: std::fmt::Display,
{
    value
        .parse()
        .unwrap_or_else(|e| panic!("{kind} value {value:?} is not ISO-8601: {e}"))
}
