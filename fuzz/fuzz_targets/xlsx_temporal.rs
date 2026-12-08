//! The XLSX temporal decoder — the ECMA-376 §18.8.31 classifier, number-format
//! resolution, and serial-to-ISO math — never panics on arbitrary format
//! codes, number-format ids, date systems, or serial values, and every value
//! it does emit is strict ISO-8601.
//!
//! The decoder is driven through its container-free sample entry point, so no
//! ZIP workbook is needed to reach it. One fuzz unit is text:
//!
//! ```text
//! <numFmtId> <date1904: 0|1> <serial>[ <format code…>]
//! ```
//!
//! Bare-id seeds (no format code) resolve through Excel's built-in table alone
//! and work with or without a trailing whitespace terminator after `<serial>`.
//! When a workbook-declared format code is present, it starts immediately after
//! the single whitespace separator following `<serial>` and is passed verbatim
//! (preserving quotes, escapes, brackets, and inner semicolons), so seeds with
//! a non-empty format code must not carry a trailing newline unless that
//! newline is intended as part of the code.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    MAX_XLSX_NUMBER_FORMAT_CHARS, XlsxTemporalSample, xlsx_temporal_sample,
};

#[path = "temporal_iso.rs"]
mod temporal_iso;

fuzz_target!(init: verify_committed_seeds(), |data: &[u8]| {
    let _ = fuzz_one(data);
});

fn fuzz_one(data: &[u8]) -> Option<XlsxTemporalSample> {
    let text = std::str::from_utf8(data).ok()?;
    let (number_format_id, rest) = split_field(text)?;
    let (date1904, rest) = split_field(rest)?;
    let (serial, code) = split_field(rest).unwrap_or((rest, ""));
    let number_format_id = number_format_id.parse::<u32>().ok()?;
    let date1904 = match date1904 {
        "0" => false,
        "1" => true,
        _ => return None,
    };
    let serial = serial.parse::<f64>().ok()?;
    let declared_code = (!code.is_empty()).then_some(code);

    let sample = xlsx_temporal_sample(number_format_id, declared_code, date1904, serial);
    assert_eq!(
        sample,
        xlsx_temporal_sample(number_format_id, declared_code, date1904, serial),
        "classification and decoding must be deterministic"
    );
    assert_format_cap(declared_code, &sample);
    if declared_code.is_some() {
        assert_eq!(
            sample.number_format_id,
            Some(number_format_id),
            "a workbook-declared code keeps the id it was declared under"
        );
    }
    assert_temporal_contract(date1904, serial, &sample);
    Some(sample)
}

/// Verify once at fuzzer startup that representative committed seeds parse
/// through the shared entry point into their expected classifications,
/// effective format ids, and verbatim format codes (catching accidental
/// trailing newlines or framing drift).
fn verify_committed_seeds() {
    let bare_id_cases: [(&str, &[u8], &str, u32); 4] = [
        (
            "builtin-date-serial",
            include_bytes!("../seeds/xlsx_temporal/builtin-date-serial"),
            "date",
            14,
        ),
        (
            "builtin-datetime-serial",
            include_bytes!("../seeds/xlsx_temporal/builtin-datetime-serial"),
            "datetime",
            22,
        ),
        (
            "builtin-duration-serial",
            include_bytes!("../seeds/xlsx_temporal/builtin-duration-serial"),
            "duration",
            46,
        ),
        (
            "date1904-serial",
            include_bytes!("../seeds/xlsx_temporal/date1904-serial"),
            "date",
            14,
        ),
    ];
    for (name, bytes, expected_declared, expected_id) in bare_id_cases {
        for variant in [bytes, bytes.trim_ascii_end()] {
            let sample = fuzz_one(variant)
                .unwrap_or_else(|| panic!("committed seed {name} failed to parse"));
            assert_eq!(
                sample.declared,
                Some(expected_declared),
                "committed seed {name} classification drifted"
            );
            assert_eq!(
                sample.number_format_id,
                Some(expected_id),
                "committed seed {name} effective number_format_id drifted"
            );
            assert!(
                sample.decoded.is_some(),
                "committed seed {name} failed to decode a temporal value"
            );
        }
    }

    let custom_dt = fuzz_one(include_bytes!("../seeds/xlsx_temporal/custom-datetime"))
        .expect("committed seed custom-datetime failed to parse");
    assert_eq!(custom_dt.declared, Some("datetime"));
    assert_eq!(custom_dt.number_format_id, Some(164));
    assert_eq!(
        custom_dt.number_format.as_deref(),
        Some("yyyy-mm-dd hh:mm:ss"),
        "custom-datetime format code drifted (check for stray trailing newline)"
    );
    assert!(custom_dt.decoded.is_some());

    let general = fuzz_one(include_bytes!("../seeds/xlsx_temporal/general-format"))
        .expect("committed seed general-format failed to parse");
    assert_eq!(general.declared, None);
    assert_eq!(general.number_format, None);
    assert!(!general.number_format_omitted);
    assert_eq!(general.decoded, None);

    let oversized = fuzz_one(include_bytes!(
        "../seeds/xlsx_temporal/oversized-format-code"
    ))
    .expect("committed seed oversized-format-code failed to parse");
    assert!(oversized.number_format_omitted);
    assert_eq!(oversized.declared, None);
    assert_eq!(oversized.number_format, None);
    assert_eq!(oversized.decoded, None);
}

/// Split the next whitespace-terminated field off `text`: the field and the
/// remainder after its terminator, so a format code keeps its own spacing.
fn split_field(text: &str) -> Option<(&str, &str)> {
    let (end, separator) = text.char_indices().find(|(_, c)| c.is_whitespace())?;
    Some((&text[..end], &text[end + separator.len_utf8()..]))
}

/// A declared code past [`MAX_XLSX_NUMBER_FORMAT_CHARS`] is omitted whole:
/// never kept as provenance, never truncated mid-token, never classified as
/// temporal.
fn assert_format_cap(declared_code: Option<&str>, sample: &XlsxTemporalSample) {
    let Some(code) = declared_code else {
        assert!(
            !sample.number_format_omitted,
            "an undeclared id cannot omit a code"
        );
        return;
    };
    let past_cap = code.chars().nth(MAX_XLSX_NUMBER_FORMAT_CHARS).is_some();
    assert_eq!(
        sample.number_format_omitted, past_cap,
        "the format cap must trip exactly past {MAX_XLSX_NUMBER_FORMAT_CHARS} codepoints"
    );
    if past_cap {
        assert_eq!(
            sample.number_format, None,
            "an oversized code must be omitted, never kept"
        );
        assert_eq!(
            sample.declared, None,
            "an omitted code must never classify as temporal"
        );
    } else if code.eq_ignore_ascii_case("General") {
        assert_eq!(sample.number_format, None, "General carries no format text");
        assert_eq!(sample.declared, None, "General is never temporal");
    } else {
        assert_eq!(
            sample.number_format.as_deref(),
            Some(code),
            "a code within the cap is the reported provenance"
        );
    }
    if let Some(reported) = &sample.number_format {
        assert!(
            reported.chars().count() <= MAX_XLSX_NUMBER_FORMAT_CHARS,
            "a reported number format exceeded the cap"
        );
    }
}

/// The decode contract: an emitted value is strict ISO-8601 of a kind its
/// classification permits (the calendar kinds narrow to `date` at midnight,
/// `datetime` otherwise), the phantom 1900-02-29 serial and any non-finite
/// serial decode to nothing, and nothing decodes when nothing was declared.
fn assert_temporal_contract(date1904: bool, serial: f64, sample: &XlsxTemporalSample) {
    if matches!(sample.declared, Some("date" | "datetime"))
        && !date1904
        && (60.0..61.0).contains(&serial)
    {
        assert!(
            sample.decoded.is_none(),
            "the phantom 1900-02-29 serial {serial} decoded to a calendar value"
        );
    }
    if !serial.is_finite() {
        assert!(
            sample.decoded.is_none(),
            "the non-finite serial {serial} decoded to a value"
        );
    }
    let Some((kind, value)) = sample.decoded.as_ref() else {
        return;
    };
    temporal_iso::assert_strict_iso(kind, value);
    let declared = sample
        .declared
        .expect("a decoded value implies a temporal classification");
    let kind_fits = match declared {
        "date" | "datetime" => matches!(*kind, "date" | "datetime"),
        other => other == *kind,
    };
    assert!(
        kind_fits,
        "a {declared} format decoded a {kind} value {value:?}"
    );
}
