//! The XLSX temporal decoder: compile a workbook's `cellXfs` number formats
//! once into a compact per-section classification, then turn a numeric
//! serial (or a `t="d"` ISO value) into a strict ISO-8601 string with
//! `jiff` as the calendar authority.
//!
//! The classification is deliberately conservative: a format code is only
//! temporal when every token is one ECMA-376 §18.8.31 actually reserves
//! for a date/time/duration, so currency, percentage, scientific,
//! text-placeholder (`@`) and literal-suffix formats (`0 days`) can never
//! false-positive. Each numeric section is classified separately (Excel's
//! `positive;negative;zero` law), so `0.00;[Red]yyyy-mm-dd` decodes a
//! negative value and leaves a positive one a number; a comparison
//! condition (`[>100]`) makes section selection value-dependent in a way
//! this decoder does not evaluate, so the whole format is rejected rather
//! than guessed at.
//!
//! Everything here runs once per DISTINCT style index (memoized), never per
//! cell; the per-cell work is an O(1) section pick plus the serial math.
//!
//! # Evaluated upstream helpers
//!
//! `office_oxide::xlsx::date` exposes `is_date_format_string`,
//! `is_date_format_id`, `is_date_cell`, and `DateTimeValue::from_serial`,
//! which were evaluated and cannot satisfy this contract directly:
//! - `is_date_format_string` accepts literal-suffix false positives such as
//!   `0 days` and does not separate date/datetime/time/duration kinds or
//!   `positive;negative;zero` sections.
//! - `is_date_format_id` returns a single boolean rather than 4-kind and
//!   per-sign-section classification.
//! - `DateTimeValue::from_serial` rounds `total_seconds` and `millisecond`
//!   independently from the fractional day, so sub-second rounding can
//!   disagree with the true timestamp by up to 400 ms (or a full second near
//!   `.5` boundaries).
//! - `is_date_cell` composes those coarse decisions.
//!
//! This module therefore reuses `office_oxide::xlsx::date::MAX_DATE_SERIAL`
//! and `office_oxide::xlsx::numfmt::builtin_format_code` alongside `jiff`
//! for exact calendar arithmetic.

use std::collections::HashMap;
use std::sync::Arc;

use jiff::ToSpan;
use office_oxide::xlsx::date::MAX_DATE_SERIAL;
use office_oxide::xlsx::numfmt::builtin_format_code;
use office_oxide::xlsx::styles::StyleSheet;

/// The cap on an XLSX `<numFmt formatCode>`, in Unicode scalar values.
/// A code past it is OMITTED (`number_format: None`,
/// `XlsxStructure::number_format_omitted: true`, the cell left
/// non-temporal) rather than truncated mid-token: a multi-megabyte code
/// is hostile input, and the check runs in O(255) time so it never scans
/// the string whole.
pub const MAX_XLSX_NUMBER_FORMAT_CHARS: usize = 255;

/// `[h]:mm:ss` elapsed durations are day-scaled; this bounds the
/// multiplied millisecond count well inside `i64` while accepting every
/// plausible spreadsheet duration (~2.7 million years).
const MAX_DURATION_DAYS: f64 = 1.0e9;

/// The temporal category a number format declares.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TemporalKind {
    Date,
    DateTime,
    Time,
    Duration,
}

impl TemporalKind {
    pub(crate) const fn as_str(self) -> &'static str {
        match self {
            Self::Date => "date",
            Self::DateTime => "datetime",
            Self::Time => "time",
            Self::Duration => "duration",
        }
    }
}

/// The classification for one numeric format section: `Some` only when
/// the section is a trustworthy date/time/duration format.
type SectionKind = Option<TemporalKind>;

/// The per-sign section classification (Excel's `positive;negative;zero`
/// law, with one section applying to every sign).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct SectionKinds {
    positive: SectionKind,
    negative: SectionKind,
    zero: SectionKind,
}

impl SectionKinds {
    /// The classification for a numeric value: which section Excel would
    /// render this value with.
    pub(crate) fn for_value(&self, value: f64) -> SectionKind {
        if value < 0.0 {
            self.negative
        } else if value > 0.0 {
            self.positive
        } else {
            self.zero
        }
    }

    fn uniform(kind: SectionKind) -> Self {
        Self {
            positive: kind,
            negative: kind,
            zero: kind,
        }
    }
}

/// One compiled `cellXfs` entry: the format's provenance plus the
/// per-section temporal classification.
#[derive(Clone, Debug, Default)]
pub(crate) struct CompiledStyle {
    /// The effective number-format id, `None` for General (or no style).
    pub(crate) number_format_id: Option<u32>,
    /// The effective format code at or under
    /// [`MAX_XLSX_NUMBER_FORMAT_CHARS`], `None` when General, absent, or
    /// omitted for size.
    pub(crate) number_format: Option<Arc<str>>,
    pub(crate) sections: SectionKinds,
}

/// The effective format code for one number-format id, shared across
/// every style that names it (so a workbook whose styles all point at
/// one `<numFmt>` holds one allocation, not one per style).
#[derive(Clone, Debug)]
enum FormatCode {
    /// General (the literal `General`, or an unoverridden built-in id 0):
    /// no provenance and no temporal meaning.
    General,
    /// A code at or under the cap, declared by the workbook and so
    /// classified from its own text.
    Declared(Arc<str>),
    /// A built-in id resolved from the reserved table, with its canonical
    /// code text when the engine's built-in table spells one.
    Builtin { id: u32, code: Option<Arc<str>> },
    /// A declared code past the cap: omitted, never truncated.
    Omitted,
}

/// The memoized style compiler a structure walk carries across all
/// sheets: at most one compilation per DISTINCT `cellXfs` index and one
/// format-code allocation per DISTINCT format id.
pub(crate) struct StyleCompiler<'a> {
    styles: Option<&'a StyleSheet>,
    codes: HashMap<u32, FormatCode>,
    compiled: HashMap<u32, CompiledStyle>,
    /// True when any compiled style's code exceeded the cap
    /// (`XlsxStructure::number_format_omitted`).
    pub(crate) number_format_omitted: bool,
}

impl<'a> StyleCompiler<'a> {
    pub(crate) fn new(styles: Option<&'a StyleSheet>) -> Self {
        Self {
            styles,
            codes: HashMap::new(),
            compiled: HashMap::new(),
            number_format_omitted: false,
        }
    }

    /// The compiled form of a cell's direct style index (`<c s="...">`),
    /// `None` for an unstyled cell, an id past the workbook's `cellXfs`, or
    /// a workbook with no stylesheet part. Row- and column-carried styles
    /// (`<row s="...">` and `<col style="...">`) are not inherited when a
    /// cell omits `s`. Cloned out (an `Arc` and two small `Copy` fields) so
    /// the caller can keep using the walk.
    pub(crate) fn compiled(&mut self, style_index: Option<u32>) -> Option<CompiledStyle> {
        let styles = self.styles?;
        let index = style_index?;
        if let Some(hit) = self.compiled.get(&index) {
            return Some(hit.clone());
        }
        if index as usize >= styles.cell_formats.len() {
            return None;
        }
        let compiled = self.compile(styles, index as usize);
        self.compiled.insert(index, compiled.clone());
        Some(compiled)
    }

    fn compile(&mut self, styles: &StyleSheet, index: usize) -> CompiledStyle {
        let xf = &styles.cell_formats[index];
        // Narrow one-level `cellStyleXfs` fallback: only a format that
        // explicitly carries neither an applied number format nor an id
        // defers to its named cell style. openpyxl writes direct
        // non-zero ids with `applyNumberFormat` absent, and those must
        // keep their own id (the fallback must not overwrite them).
        let effective = if !xf.apply_number_format && xf.number_format_id == 0 {
            xf.xf_id
                .and_then(|id| styles.cell_style_formats.get(id as usize))
                .unwrap_or(xf)
        } else {
            xf
        };
        let id = effective.number_format_id;
        let code = self.format_code(styles, id);
        if matches!(code, FormatCode::Omitted) {
            self.number_format_omitted = true;
        }
        compile_style(id, styles.number_formats.contains_key(&id), code)
    }

    /// Resolve the effective code for `id`, memoized by id: one
    /// resolution per distinct format id feeds every style that names it.
    fn format_code(&mut self, styles: &StyleSheet, id: u32) -> FormatCode {
        if let Some(hit) = self.codes.get(&id) {
            return hit.clone();
        }
        let resolved = resolve_format_code(styles.number_formats.get(&id).map(String::as_str), id);
        self.codes.insert(id, resolved.clone());
        resolved
    }
}

/// The compiled form of a resolved number format: its provenance plus the
/// per-section temporal classification. `declared` says the workbook
/// declared the code itself (an explicit `<numFmt>`), which keeps an
/// otherwise-General id's provenance. A built-in id's meaning comes from
/// the reserved table, never from re-lexing its canonical code: the table
/// is the single source of truth, and the code text is provenance. A
/// workbook's explicit `<numFmt>` override is lexed, because the workbook
/// authored that string and may have redefined the id entirely.
fn compile_style(id: u32, declared: bool, code: FormatCode) -> CompiledStyle {
    match code {
        FormatCode::General => CompiledStyle {
            // General suppresses the code, not a declared id's
            // provenance. Only the unoverridden built-in id 0 has no
            // effective id to report.
            number_format_id: (id != 0 || declared).then_some(id),
            ..CompiledStyle::default()
        },
        FormatCode::Declared(code) => CompiledStyle {
            number_format_id: Some(id),
            number_format: Some(code.clone()),
            sections: classify(&code),
        },
        FormatCode::Builtin { id, code } => CompiledStyle {
            number_format_id: Some(id),
            number_format: code,
            sections: SectionKinds::uniform(builtin_temporal_kind(id)),
        },
        FormatCode::Omitted => CompiledStyle {
            number_format_id: Some(id),
            ..CompiledStyle::default()
        },
    }
}

/// The effective code for `id`: an explicit `<numFmt>` wins over the
/// built-in table (ECMA-376 §18.8.30 lets a workbook redefine built-in
/// ids), and a code past the cap is detected in O(255) without scanning
/// the rest. Shared by the workbook's memoized compiler and the
/// container-free sample below, so both resolve a format identically.
fn resolve_format_code(declared: Option<&str>, id: u32) -> FormatCode {
    match declared {
        Some(code) => declared_code(code),
        None => match builtin_format_code(id) {
            Some(code) if code.eq_ignore_ascii_case("General") => FormatCode::General,
            // The canonical text rides as provenance; the reserved
            // table supplies the classification.
            Some(code) => FormatCode::Builtin {
                id,
                code: Some(Arc::from(code)),
            },
            // No canonical text (the locale 27–36/50–58, or an id
            // the workbook neither declares nor the table spells).
            None => FormatCode::Builtin { id, code: None },
        },
    }
}

/// One numeric cell's format resolution, classification and serial decode
/// with no workbook around it: the same steps the structure walk performs
/// once it has a cell's effective format id.
///
/// [`xlsx_temporal_sample`] is re-exported beside it, `#[doc(hidden)]`, for
/// the standalone fuzz crate's `xlsx_temporal` target only: the decoder is
/// otherwise reachable only through a parsed ZIP container, which a pure
/// classifier target cannot supply. Not part of the supported API.
#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub struct XlsxTemporalSample {
    /// The effective number-format id, `None` for the unoverridden
    /// General.
    pub number_format_id: Option<u32>,
    /// The effective format code at or under the cap, `None` when
    /// General, absent, or omitted for size.
    pub number_format: Option<Arc<str>>,
    /// True when the declared code exceeded the cap and was omitted.
    pub number_format_omitted: bool,
    /// The temporal kind the format declares for `serial`'s sign.
    pub declared: Option<&'static str>,
    /// The decoded kind and strict ISO-8601 value, `None` when nothing
    /// temporal is declared or the serial is not representable.
    pub decoded: Option<(&'static str, String)>,
}

pub fn xlsx_temporal_sample(
    number_format_id: u32,
    declared_code: Option<&str>,
    date1904: bool,
    serial: f64,
) -> XlsxTemporalSample {
    let code = resolve_format_code(declared_code, number_format_id);
    let number_format_omitted = matches!(code, FormatCode::Omitted);
    let style = compile_style(number_format_id, declared_code.is_some(), code);
    let declared = style.sections.for_value(serial);
    XlsxTemporalSample {
        number_format_id: style.number_format_id,
        number_format: style.number_format,
        number_format_omitted,
        declared: declared.map(TemporalKind::as_str),
        decoded: declared
            .and_then(|kind| decode_serial(serial, date1904, kind))
            .map(|(kind, value)| (kind.as_str(), value)),
    }
}

/// Classify a workbook-declared code, treating the literal `General` as
/// General (no format text) and an oversized code as omitted. The caller
/// retains a custom or overridden General id's provenance.
fn declared_code(code: &str) -> FormatCode {
    if code.eq_ignore_ascii_case("General") {
        return FormatCode::General;
    }
    if exceeds_format_cap(code) {
        return FormatCode::Omitted;
    }
    FormatCode::Declared(Arc::from(code))
}

/// Whether `code` holds more than [`MAX_XLSX_NUMBER_FORMAT_CHARS`]
/// scalar values. `nth(cap)` stops at the 256th code point, so a
/// multi-megabyte attribute costs 255 iterations, never a full scan.
fn exceeds_format_cap(code: &str) -> bool {
    code.char_indices()
        .nth(MAX_XLSX_NUMBER_FORMAT_CHARS)
        .is_some()
}

/// The built-in ids Excel reserves temporal meaning for. This is the
/// classification authority for every built-in id; the canonical code
/// text (where the table spells one) is provenance only, so the
/// reserved-id contract and its rendering cannot drift apart.
///
/// For the locale-dependent reserved ids (`27..=36` and `50..=58`), only
/// the exact intersection that agrees across the CJK locale tables
/// (`zh-TW`, `zh-CN`, `ja-JP`, `ko-KR`) is classified without an explicit
/// `<numFmt>`: `27..=31`, `36`, `50..=51`, `54`, `57..=58` are always
/// dates, and `32..=33` are always times. The locale-ambiguous ids
/// (`34`, `35`, `52`, `53`, `55`, `56` — dates in some locales, times in
/// others) stay `None` (ordinary numeric cells carrying
/// `number_format_id=Some(id)` and `number_format=None`) unless the
/// workbook supplies an explicit `<numFmt>` override.
fn builtin_temporal_kind(id: u32) -> SectionKind {
    match id {
        14..=17 | 27..=31 | 36 | 50..=51 | 54 | 57..=58 => Some(TemporalKind::Date),
        22 => Some(TemporalKind::DateTime),
        18..=21 | 32..=33 | 45 | 47 => Some(TemporalKind::Time),
        46 => Some(TemporalKind::Duration),
        _ => None,
    }
}

/// End of an escape/underscore/repeat directive at `i`, including the
/// whole Unicode scalar it quotes. The directive itself is ASCII, so the
/// following scalar starts on a UTF-8 boundary and needs only one char.
fn escaped_char_end(text: &str, i: usize) -> Option<usize> {
    let escaped = text.get(i + 1..)?.chars().next()?;
    Some(i + 1 + escaped.len_utf8())
}

/// Split a format into its `;`-separated sections, ignoring separators
/// inside quoted literals, escapes, and brackets. `None` when a quoted
/// literal, escape, or bracket is unterminated: the code is unreadable,
/// so it can never be a trustworthy temporal format.
fn split_sections(code: &str) -> Option<Vec<&str>> {
    let bytes = code.as_bytes();
    let mut sections = Vec::with_capacity(4);
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                if i == bytes.len() {
                    return None;
                }
                i += 1;
            }
            b'\\' | b'_' | b'*' => {
                i = escaped_char_end(code, i)?;
            }
            b'[' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i == bytes.len() {
                    return None;
                }
                i += 1;
            }
            b';' => {
                sections.push(&code[start..i]);
                start = i + 1;
                i += 1;
            }
            _ => i += 1,
        }
    }
    sections.push(&code[start..]);
    Some(sections)
}

/// The classification of a whole (<=255 code point) format code.
fn classify(code: &str) -> SectionKinds {
    let Some(sections) = split_sections(code) else {
        return SectionKinds::default();
    };
    if sections.len() > 4 {
        return SectionKinds::default();
    }
    // The fourth section is the text placeholder: never a numeric
    // section, never scanned.
    let numeric = &sections[..sections.len().min(3)];
    let mut kinds: [SectionKind; 3] = [None; 3];
    for (index, section) in numeric.iter().enumerate() {
        kinds[index] = match classify_section(section) {
            SectionScan::Temporal(kind) => Some(kind),
            SectionScan::Numeric => None,
            // A comparison-conditioned section makes the value-to-section
            // mapping something this decoder does not evaluate: reject the
            // whole format rather than claim one section's meaning.
            SectionScan::Conditioned => return SectionKinds::default(),
        };
    }
    match numeric.len() {
        1 => SectionKinds::uniform(kinds[0]),
        2 => SectionKinds {
            positive: kinds[0],
            negative: kinds[1],
            zero: kinds[0],
        },
        _ => SectionKinds {
            positive: kinds[0],
            negative: kinds[1],
            zero: kinds[2],
        },
    }
}

/// One section's scan result.
enum SectionScan {
    /// No date/time token, or a token only a numeric/text format uses.
    Numeric,
    Temporal(TemporalKind),
    /// A bracket comparison condition (`[>100]`).
    Conditioned,
}

/// Scan one numeric section once, with no regex, no recursion, and no
/// inner-loop allocation.
fn classify_section(section: &str) -> SectionScan {
    let bytes = section.as_bytes();
    let mut date = false;
    let mut time = false;
    let mut duration = false;
    let mut saw_token = false;
    let mut previous: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let byte = bytes[i].to_ascii_lowercase();
        match byte {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                if i == bytes.len() {
                    return SectionScan::Numeric;
                }
                i += 1;
            }
            b'\\' | b'_' | b'*' => {
                let Some(end) = escaped_char_end(section, i) else {
                    return SectionScan::Numeric;
                };
                i = end;
            }
            b'[' => {
                let Some(end) = bytes[i + 1..].iter().position(|&b| b == b']') else {
                    return SectionScan::Numeric;
                };
                let content = &bytes[i + 1..i + 1 + end];
                if content.iter().any(|&b| matches!(b, b'<' | b'>' | b'=')) {
                    return SectionScan::Conditioned;
                }
                if is_elapsed_unit(content) {
                    duration = true;
                    saw_token = true;
                    previous = Some(content[0].to_ascii_lowercase());
                }
                i += end + 2;
                if matches!(content, b"s" | b"S" | b"ss" | b"SS") {
                    let Some(next) = fractional_seconds_end(bytes, i) else {
                        return SectionScan::Numeric;
                    };
                    i = next;
                }
            }
            b'y' => {
                date = true;
                saw_token = true;
                previous = Some(b'y');
                i += 1;
            }
            b'e' => {
                // `E+`/`E-` is scientific notation, never a CJK year.
                if matches!(bytes.get(i + 1), Some(b'+' | b'-')) {
                    return SectionScan::Numeric;
                }
                date = true;
                saw_token = true;
                previous = Some(b'e');
                i += 1;
            }
            b'd' => {
                date = true;
                saw_token = true;
                previous = Some(b'd');
                i += 1;
            }
            b'h' => {
                time = true;
                saw_token = true;
                previous = Some(b'h');
                i += 1;
            }
            b's' => {
                time = true;
                saw_token = true;
                previous = Some(b's');
                i += 1;
                // Fractional seconds are the one legal place a numeric
                // token follows a date/time letter: `.0`/`.00`/`.000`.
                let Some(next) = fractional_seconds_end(bytes, i) else {
                    return SectionScan::Numeric;
                };
                i = next;
            }
            b'm' => {
                let mut end = i;
                while end < bytes.len() && bytes[end].eq_ignore_ascii_case(&b'm') {
                    end += 1;
                }
                let next = next_letter(section, end);
                if previous == Some(b'h') || next == Some(b's') {
                    time = true;
                } else {
                    date = true;
                }
                saw_token = true;
                previous = Some(b'm');
                i = end;
            }
            // Only the complete AM/PM and A/P markers are time tokens.
            // A stray `a`/`p` is literal decoration: on its own it must not
            // turn a General-like numeric format into a time, and beside a
            // date it must not manufacture a datetime marker.
            b'a' | b'p' => {
                let remaining = &bytes[i..];
                if remaining.len() >= 5 && remaining[..5].eq_ignore_ascii_case(b"am/pm") {
                    time = true;
                    saw_token = true;
                    previous = Some(b'a');
                    i += 5;
                } else if remaining.len() >= 3 && remaining[..3].eq_ignore_ascii_case(b"a/p") {
                    time = true;
                    saw_token = true;
                    previous = Some(b'a');
                    i += 3;
                } else {
                    i += 1;
                }
            }
            // Numeric placeholders, text placeholders, percentages, and
            // every unquoted letter that is not a date/time token: a
            // format using any of them is not a temporal format.
            b'0'..=b'9' | b'#' | b'?' | b'@' | b'%' => return SectionScan::Numeric,
            b if b.is_ascii_alphabetic() => return SectionScan::Numeric,
            // Literal separators and decoration.
            b' ' | b'/' | b'-' | b':' | b'.' | b',' | b'(' | b')' | b'$' | b'+' | b'=' => {
                i += 1;
            }
            _ => return SectionScan::Numeric,
        }
    }
    if !saw_token {
        return SectionScan::Numeric;
    }
    if duration {
        // Elapsed hours/minutes/seconds can describe one duration together,
        // but a calendar component is a second, incompatible reading. Leave
        // the serial numeric rather than silently discarding its date.
        if date {
            return SectionScan::Numeric;
        }
        return SectionScan::Temporal(TemporalKind::Duration);
    }
    match (date, time) {
        (true, true) => SectionScan::Temporal(TemporalKind::DateTime),
        (true, false) => SectionScan::Temporal(TemporalKind::Date),
        (false, true) => SectionScan::Temporal(TemporalKind::Time),
        (false, false) => SectionScan::Numeric,
    }
}

/// Consume an optional fractional-second suffix after `s`, `ss`, `[s]`,
/// or `[ss]`. Any other numeric placeholder remains invalid here.
fn fractional_seconds_end(bytes: &[u8], mut i: usize) -> Option<usize> {
    if bytes.get(i) != Some(&b'.') {
        return Some(i);
    }
    let zeros = bytes[i + 1..].iter().take_while(|&&b| b == b'0').count();
    if zeros == 0 || zeros > 3 {
        return None;
    }
    i += 1 + zeros;
    if bytes.get(i).is_some_and(u8::is_ascii_digit) {
        return None;
    }
    Some(i)
}

/// `[h]`/`[hh]`/`[m]`/`[mm]`/`[s]`/`[ss]` (case-insensitive) is Excel's
/// elapsed-duration unit; every other bracket is colour, locale, currency,
/// or DBNum decoration and carries no date/time meaning.
fn is_elapsed_unit(content: &[u8]) -> bool {
    matches!(
        content,
        b"h" | b"H" | b"hh" | b"HH" | b"m" | b"M" | b"mm" | b"MM" | b"s" | b"S" | b"ss" | b"SS"
    )
}

/// The nearest following date/time letter, skipping quoted literals,
/// escapes, brackets, and separators. Used to disambiguate `m` (minute
/// next to `s`, month otherwise).
fn next_letter(section: &str, mut i: usize) -> Option<u8> {
    let bytes = section.as_bytes();
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b'"' {
                    i += 1;
                }
                if i == bytes.len() {
                    return None;
                }
                i += 1;
            }
            b'\\' | b'_' | b'*' => {
                i = escaped_char_end(section, i)?;
            }
            b'[' => {
                i += 1;
                while i < bytes.len() && bytes[i] != b']' {
                    i += 1;
                }
                if i == bytes.len() {
                    return None;
                }
                i += 1;
            }
            b if b.is_ascii_alphabetic() => return Some(b.to_ascii_lowercase()),
            _ => i += 1,
        }
    }
    None
}

/// Decode a numeric serial under a temporal style. `None` means the serial
/// is not a value Excel's calendar can represent (non-finite, negative for
/// calendar/time formats, the phantom 1900-02-29, past 9999-12-31, or
/// beyond the serial/duration guard): the caller reports the declared kind
/// with no value and keeps `raw_serial`.
pub(crate) fn decode_serial(
    serial: f64,
    date1904: bool,
    declared: TemporalKind,
) -> Option<(TemporalKind, String)> {
    if !serial.is_finite() {
        return None;
    }
    match declared {
        TemporalKind::Duration => decode_duration(serial),
        TemporalKind::Time => decode_time(serial),
        TemporalKind::Date | TemporalKind::DateTime => decode_date(serial, date1904),
    }
}

/// Split a serial into whole days and milliseconds into the day, rounding
/// to the nearest millisecond and carrying a rounded-up day into the day
/// count (never hour 24). `None` when the magnitude is not a calendar
/// serial.
fn split_serial(serial: f64) -> Option<(i64, i64)> {
    if !(0.0..=MAX_DATE_SERIAL).contains(&serial) {
        return None;
    }
    let mut days = serial.floor() as i64;
    let fraction = serial - serial.floor();
    let mut millis = (fraction * 86_400_000.0).round() as i64;
    if millis >= 86_400_000 {
        millis -= 86_400_000;
        days += 1;
    }
    Some((days, millis))
}

fn decode_date(serial: f64, date1904: bool) -> Option<(TemporalKind, String)> {
    // The 1900 lower bound and phantom day are determined by the serial
    // the file stored, before millisecond rounding can carry 0.999… into
    // the epoch or 60.999… into the valid day 61.
    if !date1904 && (serial < 1.0 || (60.0..61.0).contains(&serial)) {
        return None;
    }
    let (days, millis) = split_serial(serial)?;
    let date = civil_date(days, date1904)?;
    let time = civil_time(millis)?;
    if millis == 0 {
        return Some((TemporalKind::Date, date.to_string()));
    }
    Some((
        TemporalKind::DateTime,
        jiff::civil::DateTime::from_parts(date, time).to_string(),
    ))
}

/// The 1900 system carries Lotus 1-2-3's phantom leap day: serials 1–59
/// are 1899-12-31 + n, serial 60 is the non-existent 1900-02-29 (refused),
/// and serials from 61 are 1899-12-30 + n. The 1904 system has no such bug.
fn civil_date(days: i64, date1904: bool) -> Option<jiff::civil::Date> {
    let (base, offset) = if date1904 {
        if days < 0 {
            return None;
        }
        (jiff::civil::date(1904, 1, 1), days)
    } else {
        match days {
            1..=59 => (jiff::civil::date(1899, 12, 31), days),
            60 => return None,
            days if days >= 61 => (jiff::civil::date(1899, 12, 30), days),
            _ => return None,
        }
    };
    // jiff's civil calendar ends at 9999-12-31, so the checked add is also
    // the upper bound the contract states.
    base.checked_add(offset.days()).ok()
}

fn decode_time(serial: f64) -> Option<(TemporalKind, String)> {
    let (_, millis) = split_serial(serial)?;
    Some((TemporalKind::Time, civil_time(millis)?.to_string()))
}

fn decode_duration(serial: f64) -> Option<(TemporalKind, String)> {
    if serial.abs() > MAX_DURATION_DAYS {
        return None;
    }
    let millis = (serial * 86_400_000.0).round();
    if !millis.is_finite() || millis.abs() > i64::MAX as f64 {
        return None;
    }
    Some((
        TemporalKind::Duration,
        jiff::SignedDuration::from_millis(millis as i64).to_string(),
    ))
}

fn civil_time(millis: i64) -> Option<jiff::civil::Time> {
    if !(0..86_400_000).contains(&millis) {
        return None;
    }
    let hour = (millis / 3_600_000) as i8;
    let minute = ((millis % 3_600_000) / 60_000) as i8;
    let second = ((millis % 60_000) / 1_000) as i8;
    let nanosecond = (millis % 1_000) as i32 * 1_000_000;
    jiff::civil::Time::new(hour, minute, second, nanosecond).ok()
}

/// Re-normalize a `t="d"` cell through jiff: strict ISO-8601 (`T`
/// separator) with fractional seconds kept, `date` at midnight and
/// `datetime` otherwise. The raw layer's own `Display` uses a space and
/// drops milliseconds, so its spelling is not the contract. Returns `None`
/// (failing closed rather than emitting an unvalidated spelling) if jiff
/// rejects the date or time components.
pub(crate) fn normalise_iso(
    value: &office_oxide::xlsx::DateTimeValue,
) -> Option<(TemporalKind, String)> {
    let year = i16::try_from(value.year).ok()?;
    let month = i8::try_from(value.month).ok()?;
    let day = i8::try_from(value.day).ok()?;
    let hour = i8::try_from(value.hour).ok()?;
    let minute = i8::try_from(value.minute).ok()?;
    let second = i8::try_from(value.second).ok()?;
    let subsec_nanos = i32::try_from(value.millisecond)
        .ok()?
        .checked_mul(1_000_000)?;
    let date = jiff::civil::Date::new(year, month, day).ok()?;
    let time = jiff::civil::Time::new(hour, minute, second, subsec_nanos).ok()?;
    if value.hour == 0 && value.minute == 0 && value.second == 0 && value.millisecond == 0 {
        return Some((TemporalKind::Date, date.to_string()));
    }
    Some((
        TemporalKind::DateTime,
        jiff::civil::DateTime::from_parts(date, time).to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use office_oxide::xlsx::styles::CellFormat;

    fn cell_xf(number_format_id: u32) -> CellFormat {
        CellFormat {
            number_format_id,
            font_index: None,
            fill_index: None,
            border_index: None,
            apply_number_format: false,
            xf_id: Some(0),
            alignment: None,
        }
    }

    fn stylesheet(
        cell_formats: Vec<CellFormat>,
        cell_style_formats: Vec<CellFormat>,
        number_formats: &[(u32, &str)],
    ) -> StyleSheet {
        StyleSheet {
            number_formats: number_formats
                .iter()
                .map(|(id, code)| (*id, (*code).to_string()))
                .collect(),
            fonts: Vec::new(),
            fills: Vec::new(),
            borders: Vec::new(),
            cell_formats,
            cell_style_formats,
        }
    }

    fn compiled(sheet: &StyleSheet, index: u32) -> CompiledStyle {
        StyleCompiler::new(Some(sheet))
            .compiled(Some(index))
            .expect("the cellXfs entry exists")
    }

    /// The temporal contract over the whole built-in id range: the ids
    /// Excel reserves for dates, datetimes, times and elapsed durations,
    /// including the unambiguous CJK locale intersection (dates `27..=31`,
    /// `36`, `50..=51`, `54`, `57..=58`; times `32..=33`) while leaving
    /// locale-ambiguous ids (`34`, `35`, `52`, `53`, `55`, `56`) unclassified
    /// unless the workbook overrides them with an explicit `<numFmt>`.
    #[test]
    fn builtin_number_format_ids_classify_across_the_reserved_table() {
        let expected = |id: u32| match id {
            14..=17 | 27..=31 | 36 | 50..=51 | 54 | 57..=58 => Some(TemporalKind::Date),
            22 => Some(TemporalKind::DateTime),
            18..=21 | 32..=33 | 45 | 47 => Some(TemporalKind::Time),
            46 => Some(TemporalKind::Duration),
            _ => None,
        };
        for id in 0..=58 {
            let sheet = stylesheet(vec![cell_xf(id)], Vec::new(), &[]);
            let style = compiled(&sheet, 0);
            assert_eq!(style.sections.positive, expected(id), "built-in id {id}");
            assert_eq!(style.sections.negative, expected(id), "built-in id {id}");
            if matches!(id, 34 | 35 | 52 | 53 | 55 | 56) {
                assert_eq!(style.number_format_id, Some(id));
                assert_eq!(style.number_format, None);
            }
        }
        // An explicit `<numFmt>` override on a locale-ambiguous id still wins.
        for id in [34, 35, 52, 53, 55, 56] {
            let sheet = stylesheet(vec![cell_xf(id)], Vec::new(), &[(id, "h:mm:ss")]);
            let style = compiled(&sheet, 0);
            assert_eq!(style.number_format_id, Some(id));
            assert_eq!(style.number_format.as_deref(), Some("h:mm:ss"));
            assert_eq!(style.sections.positive, Some(TemporalKind::Time));
        }
    }

    /// The guard against false positives: numeric, currency, percentage,
    /// scientific, text-placeholder and literal-suffix codes are never
    /// temporal, and an unreadable (unterminated) literal never is either.
    #[test]
    fn non_temporal_format_codes_never_false_positive() {
        for code in [
            "General",
            "0",
            "0.00",
            "#,##0",
            "USD #,##0.00",
            "0 days",
            "_m#,##0",
            "0.00*s",
            "@",
            "0%",
            "0.00E+00",
            "[$-409]0.00",
            "yyyy\" literal",
            "a",
            "p",
            "[h]:mm:ss yyyy-mm-dd",
            "yyyy-mm-dd [h]:mm:ss",
            "[h]yyyy",
        ] {
            assert_eq!(classify(code).positive, None, "{code}");
        }
    }

    #[test]
    fn date_time_and_duration_codes_classify() {
        use TemporalKind::{Date, DateTime, Duration, Time};
        let cases = [
            ("yyyy-mm-dd", Date),
            ("m/d/yyyy", Date),
            ("d-mmm-yy", Date),
            ("mmm-yy", Date),
            ("mmmmm", Date),
            ("m/d/yyyy h:mm", DateTime),
            ("yyyy-mm-dd hh:mm:ss", DateTime),
            ("h:mm AM/PM", Time),
            ("h:mm A/P", Time),
            ("h:mm p", Time),
            ("yyyy-mm-ddp", Date),
            ("h:mm:ss", Time),
            ("hh:mm:ss.000", Time),
            ("mm:ss", Time),
            ("mm:ss.0", Time),
            ("[h]:mm:ss", Duration),
            ("[hh]:mm:ss", Duration),
            ("[mm]", Duration),
            ("[ss].0", Duration),
            ("[ss].00", Duration),
            ("[$-409]e/m/d", Date),
            ("yyyy\"\u{5e74}\"m\"\u{6708}\"d\"\u{65e5}\"", Date),
            (r#"yyyy\年m\月d\日"#, Date),
        ];
        for (code, expected) in cases {
            assert_eq!(classify(code).positive, Some(expected), "{code}");
        }
    }

    /// Excel's `positive;negative;zero` law: a section is picked by the
    /// value's sign, so a mixed format can decode one sign only.
    #[test]
    fn per_section_formats_resolve_by_value_sign() {
        let two = classify("0.00;[Red]yyyy-mm-dd");
        assert_eq!(two.positive, None);
        assert_eq!(two.negative, Some(TemporalKind::Date));
        assert_eq!(two.zero, None);

        // In a two-section format (`positive;negative`), zero inherits the
        // positive section's classification.
        let two_zero_temporal = classify("yyyy-mm-dd;0");
        assert_eq!(two_zero_temporal.positive, Some(TemporalKind::Date));
        assert_eq!(two_zero_temporal.negative, None);
        assert_eq!(two_zero_temporal.zero, Some(TemporalKind::Date));

        let three = classify("yyyy-mm-dd;0;[h]:mm:ss");
        assert_eq!(three.positive, Some(TemporalKind::Date));
        assert_eq!(three.negative, None);
        assert_eq!(three.zero, Some(TemporalKind::Duration));

        // The fourth section formats text and is never classified as a
        // numeric temporal section, whichever tokens it contains.
        let with_text = classify("yyyy-mm-dd;0;0;@");
        assert_eq!(with_text.positive, Some(TemporalKind::Date));
        assert_eq!(with_text.negative, None);
        assert_eq!(with_text.zero, None);
        let temporal_text = classify("0;0;0;yyyy-mm-dd");
        assert_eq!(temporal_text.positive, None);
        assert_eq!(temporal_text.negative, None);
        assert_eq!(temporal_text.zero, None);

        let conditioned = classify("[>100]yyyy-mm-dd");
        assert_eq!(conditioned.positive, None);
        assert_eq!(conditioned.negative, None);
    }

    #[test]
    fn a_declared_code_overrides_the_builtin_meaning() {
        let sheet = stylesheet(vec![cell_xf(14)], Vec::new(), &[(14, "0.00")]);
        let style = compiled(&sheet, 0);
        assert_eq!(style.number_format_id, Some(14));
        assert_eq!(style.number_format.as_deref(), Some("0.00"));
        assert_eq!(style.sections.positive, None);
    }

    #[test]
    fn declared_general_formats_keep_their_effective_ids() {
        let sheet = stylesheet(vec![cell_xf(164)], Vec::new(), &[(164, "General")]);
        let style = compiled(&sheet, 0);
        assert_eq!(style.number_format_id, Some(164));
        assert_eq!(style.number_format, None);
        assert_eq!(style.sections.positive, None);

        let overridden_zero = stylesheet(vec![cell_xf(0)], Vec::new(), &[(0, "General")]);
        let style = compiled(&overridden_zero, 0);
        assert_eq!(style.number_format_id, Some(0));
        assert_eq!(style.number_format, None);

        let ordinary = stylesheet(vec![cell_xf(0)], Vec::new(), &[]);
        let style = compiled(&ordinary, 0);
        assert_eq!(style.number_format_id, None);
        assert_eq!(style.number_format, None);
    }

    #[test]
    fn a_bare_cell_format_inherits_its_named_cell_style() {
        let inherited = cell_xf(14);
        let bare = cell_xf(0);
        let sheet = stylesheet(vec![bare], vec![inherited], &[]);
        let style = compiled(&sheet, 0);
        assert_eq!(style.number_format_id, Some(14));
        assert_eq!(style.number_format.as_deref(), Some("m/d/yyyy"));
        assert_eq!(style.sections.positive, Some(TemporalKind::Date));
    }

    /// A direct non-zero id with `applyNumberFormat` absent (openpyxl's
    /// own spelling) must keep its id, never lose it to the cell-style
    /// fallback.
    #[test]
    fn a_direct_number_format_id_survives_the_cell_style_fallback() {
        let direct = cell_xf(164);
        let plain_style = cell_xf(0);
        let sheet = stylesheet(vec![direct], vec![plain_style], &[(164, "yyyy-mm-dd")]);
        let style = compiled(&sheet, 0);
        assert_eq!(style.number_format_id, Some(164));
        assert_eq!(style.sections.positive, Some(TemporalKind::Date));
    }

    /// An explicit General override (`numFmtId=0` with `applyNumberFormat=1`)
    /// suppresses inheritance from a temporal `cellStyleXf` so the cell stays
    /// ordinary numeric.
    #[test]
    fn explicit_apply_number_format_general_overrides_temporal_cell_style() {
        let mut override_general = cell_xf(0);
        override_general.apply_number_format = true;
        let date_style = cell_xf(14);
        let sheet = stylesheet(vec![override_general], vec![date_style], &[]);
        let style = compiled(&sheet, 0);
        assert_eq!(style.number_format_id, None);
        assert_eq!(style.number_format, None);
        assert_eq!(style.sections.positive, None);
        assert_eq!(style.sections.negative, None);
        assert_eq!(style.sections.zero, None);
    }

    /// `office_oxide 0.1.17` exposes `applyNumberFormat` as a plain `bool`,
    /// collapsing absent and explicit `applyNumberFormat="0"`. Because common
    /// writers such as `openpyxl` omit `applyNumberFormat` on direct non-zero
    /// `numFmtId` entries, a non-zero `numFmtId` with `apply_number_format:
    /// false` still applies its direct format id rather than falling back to
    /// `cellStyleXfs` (disclosed in `docs/documents.md` until upstream exposes
    /// tri-state `applyNumberFormat`).
    #[test]
    fn non_zero_num_fmt_id_with_false_apply_number_format_applies_direct_id() {
        let mut direct_date = cell_xf(14);
        direct_date.apply_number_format = false;
        let general_style = cell_xf(0);
        let sheet = stylesheet(vec![direct_date], vec![general_style], &[]);
        let style = compiled(&sheet, 0);
        assert_eq!(style.number_format_id, Some(14));
        assert_eq!(style.number_format.as_deref(), Some("m/d/yyyy"));
        assert_eq!(style.sections.positive, Some(TemporalKind::Date));
    }

    /// A hostile multi-megabyte code is omitted after the cap check, not
    /// copied, classified, or truncated mid-token.
    #[test]
    fn an_oversized_number_format_code_is_omitted_not_truncated() {
        let huge = "y".repeat(5 * 1024 * 1024);
        let sheet = stylesheet(vec![cell_xf(164)], Vec::new(), &[(164, &huge)]);
        let mut compiler = StyleCompiler::new(Some(&sheet));
        let style = compiler
            .compiled(Some(0))
            .expect("the cellXfs entry exists");
        assert!(compiler.number_format_omitted);
        assert_eq!(style.number_format_id, Some(164));
        assert_eq!(style.number_format, None);
        assert_eq!(style.sections.positive, None);
    }

    #[test]
    fn the_number_format_cap_counts_unicode_scalar_values() {
        let at_cap = format!("\"{}\"yyyy", "🦀".repeat(MAX_XLSX_NUMBER_FORMAT_CHARS - 6));
        let sheet = stylesheet(vec![cell_xf(164)], Vec::new(), &[(164, &at_cap)]);
        let style = compiled(&sheet, 0);
        assert_eq!(style.number_format.as_deref(), Some(at_cap.as_str()));
        assert_eq!(style.sections.positive, Some(TemporalKind::Date));

        let over_cap = format!("{at_cap}y");
        let sheet = stylesheet(vec![cell_xf(164)], Vec::new(), &[(164, &over_cap)]);
        let mut compiler = StyleCompiler::new(Some(&sheet));
        let style = compiler.compiled(Some(0)).unwrap();
        assert_eq!(style.number_format, None);
        assert!(compiler.number_format_omitted);
    }

    #[test]
    fn a_style_index_past_the_cell_formats_is_unstyled() {
        let sheet = stylesheet(vec![cell_xf(14)], Vec::new(), &[]);
        let mut compiler = StyleCompiler::new(Some(&sheet));
        assert!(compiler.compiled(Some(7)).is_none());
        assert!(compiler.compiled(None).is_none());
    }

    fn date_1900(serial: f64) -> (TemporalKind, String) {
        decode_serial(serial, false, TemporalKind::Date).expect("a representable date")
    }

    fn date_1904(serial: f64) -> (TemporalKind, String) {
        decode_serial(serial, true, TemporalKind::Date).expect("a representable date")
    }

    #[test]
    fn the_1900_epoch_keeps_the_excel_leap_bug_boundary() {
        assert_eq!(date_1900(1.0), (TemporalKind::Date, "1900-01-01".into()));
        assert_eq!(date_1900(59.0), (TemporalKind::Date, "1900-02-28".into()));
        // The phantom 1900-02-29 and its fraction are not dates.
        assert_eq!(decode_serial(60.0, false, TemporalKind::Date), None);
        assert_eq!(decode_serial(60.5, false, TemporalKind::Date), None);
        assert_eq!(decode_serial(60.999999999, false, TemporalKind::Date), None);
        assert_eq!(date_1900(61.0), (TemporalKind::Date, "1900-03-01".into()));
        assert_eq!(
            date_1900(46037.0),
            (TemporalKind::Date, "2026-01-15".into())
        );
        assert_eq!(
            date_1900(2958465.0),
            (TemporalKind::Date, "9999-12-31".into())
        );
        // Past Excel's last representable day, and any serial below 1 —
        // including one close enough to round up to the epoch.
        assert_eq!(decode_serial(2958466.0, false, TemporalKind::Date), None);
        assert_eq!(decode_serial(0.5, false, TemporalKind::Date), None);
        assert_eq!(decode_serial(0.999999999, false, TemporalKind::Date), None);
    }

    #[test]
    fn the_1904_epoch_has_no_leap_bug_adjustment() {
        assert_eq!(date_1904(0.0), (TemporalKind::Date, "1904-01-01".into()));
        assert_eq!(date_1904(60.0), (TemporalKind::Date, "1904-03-01".into()));
        assert_eq!(
            date_1904(44575.0),
            (TemporalKind::Date, "2026-01-15".into())
        );
        assert_eq!(
            decode_serial(0.5, true, TemporalKind::Date),
            Some((TemporalKind::DateTime, "1904-01-01T12:00:00".into()))
        );
        assert_eq!(decode_serial(-1.0, true, TemporalKind::Date), None);
    }

    #[test]
    fn a_serial_rounding_to_midnight_carries_the_day_not_hour_24() {
        assert_eq!(
            date_1900(46037.999999999),
            (TemporalKind::Date, "2026-01-16".into())
        );
        assert_eq!(
            date_1900(46037.5),
            (TemporalKind::DateTime, "2026-01-15T12:00:00".into())
        );
    }

    #[test]
    fn unrepresentable_serials_decode_to_nothing() {
        for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, 1.0e300] {
            assert_eq!(decode_serial(bad, false, TemporalKind::Date), None, "{bad}");
        }
    }

    #[test]
    fn time_serials_decode_the_fractional_day_and_wrap_midnight() {
        assert_eq!(
            decode_serial(0.0, false, TemporalKind::Time),
            Some((TemporalKind::Time, "00:00:00".into()))
        );
        assert_eq!(
            decode_serial(0.5, false, TemporalKind::Time),
            Some((TemporalKind::Time, "12:00:00".into()))
        );
        // A time-only format on a full datetime serial decodes its time of day,
        // independent of the workbook epoch or phantom-day date rules.
        assert_eq!(
            decode_serial(1.0, false, TemporalKind::Time),
            Some((TemporalKind::Time, "00:00:00".into()))
        );
        assert_eq!(
            decode_serial(46024.521006944444, false, TemporalKind::Time),
            Some((TemporalKind::Time, "12:30:15".into()))
        );
        assert_eq!(
            decode_serial(60.5, false, TemporalKind::Time),
            Some((TemporalKind::Time, "12:00:00".into()))
        );
        assert_eq!(
            decode_serial(0.75, true, TemporalKind::Time),
            Some((TemporalKind::Time, "18:00:00".into()))
        );
        // A fraction that rounds up to 24:00 wraps cleanly to 00:00:00.
        assert_eq!(
            decode_serial(0.999999999, false, TemporalKind::Time),
            Some((TemporalKind::Time, "00:00:00".into()))
        );
        // Negative, non-finite, and out-of-magnitude serials still fail closed.
        for bad in [
            -0.5,
            f64::NAN,
            f64::INFINITY,
            f64::NEG_INFINITY,
            MAX_DATE_SERIAL + 1.0,
        ] {
            assert_eq!(decode_serial(bad, false, TemporalKind::Time), None, "{bad}");
        }
    }

    #[test]
    fn elapsed_durations_are_checked_and_signed() {
        let (kind, text) = decode_serial(1.520833333333333, false, TemporalKind::Duration)
            .expect("a representable duration");
        assert_eq!(kind, TemporalKind::Duration);
        assert_eq!(text, "PT36H30M");
        assert_eq!(
            decode_serial(-0.5, false, TemporalKind::Duration).map(|(_, text)| text),
            Some("-PT12H".into())
        );
        assert_eq!(
            decode_serial(0.0, false, TemporalKind::Duration).map(|(_, text)| text),
            Some("PT0S".into())
        );
        assert_eq!(
            decode_serial(1.0e9 + 1.0, false, TemporalKind::Duration),
            None
        );
        assert_eq!(decode_serial(f64::NAN, false, TemporalKind::Duration), None);
    }

    #[test]
    fn iso_date_cells_are_renormalized_to_strict_separators() {
        let midnight = office_oxide::xlsx::DateTimeValue {
            year: 2026,
            month: 1,
            day: 2,
            hour: 0,
            minute: 0,
            second: 0,
            millisecond: 0,
        };
        assert_eq!(
            normalise_iso(&midnight),
            Some((TemporalKind::Date, "2026-01-02".into()))
        );
        let with_millis = office_oxide::xlsx::DateTimeValue {
            year: 2026,
            month: 1,
            day: 2,
            hour: 3,
            minute: 4,
            second: 5,
            millisecond: 120,
        };
        assert_eq!(
            normalise_iso(&with_millis),
            Some((TemporalKind::DateTime, "2026-01-02T03:04:05.12".into()))
        );
        let invalid = office_oxide::xlsx::DateTimeValue {
            year: 2026,
            month: 13,
            day: 2,
            hour: 0,
            minute: 0,
            second: 0,
            millisecond: 0,
        };
        assert_eq!(normalise_iso(&invalid), None);
    }

    /// The container-free sample the standalone fuzz target drives starts
    /// after `StyleCompiler::compile`'s `apply_number_format` / `cellStyleXfs`
    /// fallback: given the resolved format id and code, both paths share one
    /// format-code resolution, one classification, and one decoded value.
    #[test]
    fn the_sample_seam_matches_the_workbook_style_compiler() {
        let sheet = stylesheet(
            vec![cell_xf(14), cell_xf(164), cell_xf(0)],
            Vec::new(),
            &[(14, "0.00"), (164, "[h]:mm:ss")],
        );
        let mut compiler = StyleCompiler::new(Some(&sheet));
        for (index, id) in [(0, 14), (1, 164), (2, 0)] {
            let compiled = compiler
                .compiled(Some(index))
                .expect("the cellXfs entry exists");
            let declared_code = sheet.number_formats.get(&id).map(String::as_str);
            for serial in [46037.5, 0.0, -0.5, 60.5] {
                let sampled = xlsx_temporal_sample(id, declared_code, false, serial);
                assert_eq!(sampled.number_format_id, compiled.number_format_id);
                assert_eq!(sampled.number_format, compiled.number_format);
                let declared = compiled.sections.for_value(serial);
                assert_eq!(sampled.declared, declared.map(TemporalKind::as_str));
                assert_eq!(
                    sampled.decoded,
                    declared
                        .and_then(|kind| decode_serial(serial, false, kind))
                        .map(|(kind, value)| (kind.as_str(), value)),
                );
            }
        }
    }
}
