//! The XLSX temporal decoder — the ECMA-376 §18.8.31 classifier, number-format
//! resolution, and serial-to-ISO math — never panics on arbitrary format
//! codes, number-format ids, date systems, or serial values, and every value
//! it does emit is strict ISO-8601.
//!
//! The decoder is driven through its container-free sample entry point, so no
//! ZIP workbook is needed to reach it. One fuzz unit is text:
//!
//! ```text
//! <numFmtId> <date1904: 0|1> <serial> <format code…>
//! ```
//!
//! The three fields are whitespace-terminated and the format code is the
//! remainder verbatim, so quotes, escapes, brackets, and inner semicolons
//! survive. An empty remainder means the workbook declared no `<numFmt>`
//! override and the id resolves through Excel's built-in table alone — the
//! layout `fuzz/seeds/xlsx_temporal/` stores, where each seed ends immediately
//! after its code (a trailing newline would become part of the code).

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    MAX_XLSX_NUMBER_FORMAT_CHARS, XlsxTemporalSample, xlsx_temporal_sample,
};

#[path = "temporal_iso.rs"]
mod temporal_iso;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let Some((number_format_id, rest)) = split_field(text) else {
        return;
    };
    let Some((date1904, rest)) = split_field(rest) else {
        return;
    };
    let Some((serial, code)) = split_field(rest) else {
        return;
    };
    let Ok(number_format_id) = number_format_id.parse::<u32>() else {
        return;
    };
    let date1904 = match date1904 {
        "0" => false,
        "1" => true,
        _ => return,
    };
    let Ok(serial) = serial.parse::<f64>() else {
        return;
    };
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
});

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
