//! Non-PDF document conversion, inspection, sniffing, and bounded-read
//! surfaces never panic on arbitrary bytes.
//!
//! Every format is dispatched explicitly through [`NonPdfFormat`], excluding
//! PDF so `pdf_oxide` is never invoked here (including when `sniff(data)`
//! reports `"pdf"`). Errors are expected on malformed or unrecognized
//! payloads; only panics, crashes, or contract violations are bugs.

#![no_main]

use std::io::Cursor;

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    Backend, ConvertOptions, DEFAULT_XLSX_CELL_CHARS, Kind, MAX_STRUCTURE_ENTRIES,
    MAX_XLSX_NUMBER_FORMAT_CHARS, MAX_XLSX_STRUCTURE_TEXT_BYTES, StructureOptions,
    StructurePayload, XlsxScalar, XlsxStructure, document_structure, has_macros, html_extract,
    html_title, probe_structure_capability, read_bounded_into, sniff, to_markdown_with,
    to_text_with,
};

#[path = "temporal_iso.rs"]
mod temporal_iso;

const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_TITLE_CHARS: usize = 256;
const READ_CHUNK_BYTES: usize = 64 * 1024;
/// Committed XLSX seed framed for [`Input`] (`<u32 LE selector><u16 LE ceiling><raw ZIP>`).
/// Do not drop a raw ZIP (`PK\x03\x04`) into `fuzz/seeds/documents_nonpdf/`:
/// its leading bytes (`0x04034b50`) decode as variant 0 (`NonPdfFormat::Html`),
/// silently bypassing the XLSX lane. Validated once at startup by `verify_xlsx_seed`.
const XLSX_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/xlsx_temporal_structure");

#[derive(Arbitrary, Clone, Copy, Debug)]
enum NonPdfFormat {
    Html,
    Xhtml,
    Doc,
    Docx,
    Xlsx,
    Xls,
    Ppt,
    Pptx,
    Rtf,
    Odt,
    Ods,
    Odp,
    Epub,
    Csv,
    Tsv,
    Msg,
}

impl NonPdfFormat {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Html => "html",
            Self::Xhtml => "xhtml",
            Self::Doc => "doc",
            Self::Docx => "docx",
            Self::Xlsx => "xlsx",
            Self::Xls => "xls",
            Self::Ppt => "ppt",
            Self::Pptx => "pptx",
            Self::Rtf => "rtf",
            Self::Odt => "odt",
            Self::Ods => "ods",
            Self::Odp => "odp",
            Self::Epub => "epub",
            Self::Csv => "csv",
            Self::Tsv => "tsv",
            Self::Msg => "msg",
        }
    }

    const fn expected_kind(self) -> Kind {
        match self {
            Self::Html | Self::Xhtml => Kind::Html,
            Self::Doc => Kind::Doc,
            Self::Docx => Kind::Docx,
            Self::Xlsx | Self::Xls => Kind::Excel,
            Self::Ppt => Kind::Ppt,
            Self::Pptx => Kind::Pptx,
            Self::Rtf => Kind::Rtf,
            Self::Odt => Kind::Odt,
            Self::Ods => Kind::Ods,
            Self::Odp => Kind::Odp,
            Self::Epub => Kind::Epub,
            Self::Csv | Self::Tsv => Kind::Csv,
            Self::Msg => Kind::Msg,
        }
    }
}

/// Exhaustive over `Kind` so any new document format added to `documents_impl`
/// forces an explicit structure-capability decision here.
const fn kind_supports_structure(kind: Kind) -> bool {
    match kind {
        Kind::Html | Kind::Docx | Kind::Excel | Kind::Msg => true,
        Kind::Pdf
        | Kind::Doc
        | Kind::Ppt
        | Kind::Pptx
        | Kind::Rtf
        | Kind::Odt
        | Kind::Ods
        | Kind::Odp
        | Kind::Epub
        | Kind::Csv => false,
    }
}

/// Binary `Arbitrary` framing for `documents_nonpdf` corpus entries:
/// 4-byte `<u32 LE selector>` (`NonPdfFormat`), 2-byte `<u16 LE ceiling>`,
/// followed by the remaining raw payload bytes borrowed directly via
/// `arbitrary_take_rest` (zero-copy, no length-prefix corruption of ZIP bytes).
#[derive(Arbitrary, Debug)]
struct Input<'a> {
    format: NonPdfFormat,
    ceiling: u16,
    data: &'a [u8],
}

fuzz_target!(init: verify_xlsx_seed(), |input: Input<'_>| {
    fuzz_one(input);
});

/// Verify once at fuzzer startup that the committed XLSX seed decodes through
/// `Arbitrary` into `NonPdfFormat::Xlsx` with its contiguous raw ZIP payload,
/// reaches `document_structure`, exercises all five positive structure
/// sentinels, and satisfies the full XLSX structure contract.
fn verify_xlsx_seed() {
    let seed_input = Input::arbitrary_take_rest(Unstructured::new(XLSX_SEED))
        .expect("committed XLSX seed must decode via Arbitrary");
    assert!(
        matches!(seed_input.format, NonPdfFormat::Xlsx),
        "committed XLSX seed must select NonPdfFormat::Xlsx, got {:?}",
        seed_input.format
    );
    assert_eq!(
        seed_input.data,
        &XLSX_SEED[6..],
        "committed XLSX seed must borrow the contiguous ZIP payload after the 6-byte header"
    );
    assert_eq!(
        usize::from(seed_input.ceiling),
        seed_input.data.len(),
        "committed XLSX seed ceiling must match payload length"
    );
    let report = document_structure(
        seed_input.data.to_vec(),
        None,
        Some(seed_input.format.as_str()),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .expect("committed XLSX seed must parse through document_structure");
    let StructurePayload::Xlsx(xlsx) = report.payload else {
        panic!("committed XLSX seed did not return an Xlsx payload");
    };
    let sheet = xlsx
        .sheets
        .first()
        .expect("committed XLSX seed must have a worksheet");
    assert!(
        sheet
            .cells
            .iter()
            .any(|c| c.kind == "date" && c.value == Some(XlsxScalar::Text("2026-01-15".into()))),
        "committed XLSX seed must exercise temporal decoding"
    );
    assert!(
        sheet
            .cells
            .iter()
            .any(|c| c.kind == "string" && c.value == Some(XlsxScalar::Text("hello".into()))),
        "committed XLSX seed must exercise shared-string interning"
    );
    assert!(
        sheet
            .cells
            .iter()
            .any(|c| c.formula.as_deref() == Some("1+1")),
        "committed XLSX seed must exercise formula marshalling"
    );
    assert!(
        sheet
            .comments
            .iter()
            .any(|c| c.author.as_deref() == Some("QA") && c.text == "seed note"),
        "committed XLSX seed must exercise comment marshalling"
    );
    assert!(
        xlsx.defined_names.iter().any(|d| d.name == "SeedRange"),
        "committed XLSX seed must exercise defined-name marshalling"
    );
    assert_xlsx_structure_contract(&xlsx);
}

fn fuzz_one(input: Input<'_>) {
    if input.data.len() > MAX_INPUT_BYTES {
        return;
    }
    let data = input.data;

    // 1. Sniffing and macro detection never panic and stay deterministic. We
    //    never feed sniff's result (or `format = None`) into conversion so PDF
    //    bytes never reach `pdf_oxide`.
    let sniffed = sniff(data);
    assert_eq!(sniffed, sniff(data), "sniff must be deterministic");
    let _ = has_macros(data);

    // 2. HTML title scanning and fused HTML extraction never panic, and any
    //    returned title respects the caller's codepoint budget with no ASCII
    //    control characters.
    let title = html_title(data, Some(MAX_TITLE_CHARS));
    if let Some(ref t) = title {
        assert!(
            t.chars().count() <= MAX_TITLE_CHARS,
            "html_title exceeded max_chars budget ({MAX_TITLE_CHARS}): len={}",
            t.chars().count()
        );
        assert!(
            !t.chars().any(|c| c.is_ascii_control()),
            "html_title leaked an ASCII control character"
        );
    }
    if let Ok(extracted) = html_extract(
        data.to_vec(),
        Some(MAX_TITLE_CHARS),
        ConvertOptions::default(),
    ) {
        assert_eq!(
            extracted.title, title,
            "html_extract title disagreed with html_title"
        );
    }

    // 3. Explicit non-PDF format dispatch across conversion and structure
    //    surfaces. Every format name resolves to its non-PDF `Kind` verbatim.
    let fmt_name = input.format.as_str();
    let expected_kind = input.format.expected_kind();
    assert_ne!(expected_kind, Kind::Pdf, "PDF must never be dispatched");
    assert_eq!(
        Kind::from_name(fmt_name),
        Some(expected_kind),
        "NonPdfFormat name {fmt_name:?} drifted from Kind::from_name"
    );

    let _ = to_markdown_with(
        data.to_vec(),
        None,
        Some(fmt_name),
        Backend::Auto,
        None,
        ConvertOptions::default(),
    );
    let _ = to_text_with(
        data.to_vec(),
        None,
        Some(fmt_name),
        Backend::Auto,
        None,
        ConvertOptions::default(),
    );

    let probe = probe_structure_capability(data, None, Some(fmt_name), Backend::Auto);
    if let Ok(probed) = probe {
        assert_eq!(
            probed,
            Some(expected_kind),
            "probe_structure_capability disagreed with explicit format {fmt_name:?}"
        );
    }
    if kind_supports_structure(expected_kind) {
        let opts = StructureOptions::default();
        if let Ok(report) =
            document_structure(data.to_vec(), None, Some(fmt_name), Backend::Auto, &opts)
            && let StructurePayload::Xlsx(xlsx) = report.payload
        {
            assert_xlsx_structure_contract(&xlsx);
        }
    }

    // 4. Bounded reader stops at `ceiling + 1`, returns exact bytes when
    //    within ceiling, flags overflow when above ceiling, and never buffers
    //    unboundedly.
    let ceiling = usize::from(input.ceiling) % (MAX_INPUT_BYTES + 1);
    let Ok((buf, exceeded)) = read_bounded_into(Cursor::new(data), Vec::new(), ceiling) else {
        panic!(
            "read_bounded_into on in-memory Cursor failed for len={} ceiling={ceiling}",
            data.len()
        );
    };
    if data.len() <= ceiling {
        assert!(
            !exceeded,
            "read_bounded_into flagged overflow when len={} <= ceiling={ceiling}",
            data.len()
        );
        assert_eq!(
            buf.as_slice(),
            data,
            "read_bounded_into altered bytes within ceiling"
        );
    } else {
        assert!(
            exceeded,
            "read_bounded_into missed overflow when len={} > ceiling={ceiling}",
            data.len()
        );
        assert_eq!(
            buf.len(),
            ceiling + 1,
            "read_bounded_into did not stop at ceiling + 1"
        );
        assert_eq!(
            buf.as_slice(),
            &data[..=ceiling],
            "read_bounded_into prefix mismatch on overflow"
        );
        assert!(
            buf.capacity() <= ceiling + 1 + READ_CHUNK_BYTES,
            "read_bounded_into over-allocated: capacity={} ceiling={ceiling}",
            buf.capacity()
        );
    }
}

/// Assert a string field respects `DEFAULT_XLSX_CELL_CHARS` and charge its
/// UTF-8 byte length against the cumulative payload budget.
fn charge_bounded_field(text: &str, label: &str, text_bytes: &mut usize) {
    let codepoints = text.chars().count();
    assert!(
        codepoints <= DEFAULT_XLSX_CELL_CHARS,
        "{label} exceeded per-field cap: {codepoints} codepoints"
    );
    *text_bytes = text_bytes.saturating_add(text.len());
}

/// Parse an Excel A1 reference (`"B3"`, `"XFD1048576"`) into 0-based
/// `(row, col)` coordinates.
fn parse_a1_ref(reference: &str) -> Option<(usize, usize)> {
    let bytes = reference.as_bytes();
    let col_end = bytes
        .iter()
        .position(|b| b.is_ascii_digit())
        .filter(|&p| p > 0)?;
    let mut col: usize = 0;
    for &b in &bytes[..col_end] {
        if !b.is_ascii_uppercase() {
            return None;
        }
        col = col
            .checked_mul(26)?
            .checked_add(usize::from(b - b'A') + 1)?;
    }
    let row_bytes = &bytes[col_end..];
    if row_bytes.is_empty() || row_bytes[0] == b'0' || !row_bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let row_one_based: usize = reference[col_end..].parse().ok()?;
    let row = row_one_based.checked_sub(1)?;
    Some((row, col - 1))
}

/// The XLSX structure payload's contract on whatever workbook the bytes happen
/// to make: a closed cell-kind vocabulary, total admitted entries across
/// metadata and cells inside `MAX_STRUCTURE_ENTRIES`, every file-controlled
/// variable-length text field capped at `DEFAULT_XLSX_CELL_CHARS` (and
/// `number_format` at `MAX_XLSX_NUMBER_FORMAT_CHARS`), cumulative emitted text
/// across defined names, chartsheet/unreadable-sheet/unreadable-part names,
/// sheet headers, merged ranges, hyperlinks, comments, cell values, cell
/// formulas, and per-cell number formats inside `MAX_XLSX_STRUCTURE_TEXT_BYTES`,
/// a raw serial only on a numeric temporal cell, every temporal value strict
/// ISO-8601, and consistent 0-based cell coordinates, A1 references,
/// `used_range`, `max_row`, and `max_col`.
fn assert_xlsx_structure_contract(xlsx: &XlsxStructure) {
    let mut text_bytes = 0usize;
    let mut any_item_truncated = false;
    let mut total_entries = xlsx
        .sheets
        .len()
        .saturating_add(xlsx.chartsheets.len())
        .saturating_add(xlsx.unreadable_sheets.len())
        .saturating_add(xlsx.unreadable_parts.len())
        .saturating_add(xlsx.defined_names.len());

    for dn in &xlsx.defined_names {
        charge_bounded_field(&dn.name, "defined_name.name", &mut text_bytes);
        charge_bounded_field(&dn.value, "defined_name.value", &mut text_bytes);
        if let Some(sheet_name) = &dn.local_sheet_name {
            charge_bounded_field(sheet_name, "defined_name.local_sheet_name", &mut text_bytes);
        }
        any_item_truncated |= dn.text_truncated;
    }

    for chartsheet in &xlsx.chartsheets {
        charge_bounded_field(chartsheet, "xlsx.chartsheets", &mut text_bytes);
    }
    for unreadable in &xlsx.unreadable_sheets {
        charge_bounded_field(unreadable, "xlsx.unreadable_sheets", &mut text_bytes);
    }
    for part in &xlsx.unreadable_parts {
        charge_bounded_field(part, "xlsx.unreadable_parts", &mut text_bytes);
    }

    for sheet in &xlsx.sheets {
        total_entries = total_entries
            .saturating_add(sheet.merged_cells.len())
            .saturating_add(sheet.hyperlinks.len())
            .saturating_add(sheet.comments.len())
            .saturating_add(sheet.cells.len());
        charge_bounded_field(&sheet.name, "sheet.name", &mut text_bytes);
        if let Some(dim) = &sheet.declared_dimension {
            charge_bounded_field(dim, "sheet.declared_dimension", &mut text_bytes);
        }
        if let Some(damage) = &sheet.damage {
            charge_bounded_field(damage, "sheet.damage", &mut text_bytes);
        }
        for merged in &sheet.merged_cells {
            charge_bounded_field(merged, "sheet.merged_cells", &mut text_bytes);
        }
        for link in &sheet.hyperlinks {
            charge_bounded_field(&link.cell_ref, "hyperlink.cell_ref", &mut text_bytes);
            if let Some(href) = &link.href {
                charge_bounded_field(href, "hyperlink.href", &mut text_bytes);
            }
            if let Some(anchor) = &link.anchor {
                charge_bounded_field(anchor, "hyperlink.anchor", &mut text_bytes);
            }
            if let Some(tooltip) = &link.tooltip {
                charge_bounded_field(tooltip, "hyperlink.tooltip", &mut text_bytes);
            }
            any_item_truncated |= link.text_truncated;
        }
        for comment in &sheet.comments {
            charge_bounded_field(&comment.cell_ref, "comment.cell_ref", &mut text_bytes);
            if let Some(author) = &comment.author {
                charge_bounded_field(author, "comment.author", &mut text_bytes);
            }
            charge_bounded_field(&comment.text, "comment.text", &mut text_bytes);
            any_item_truncated |= comment.text_truncated;
        }
        let sheet_bounds = match (sheet.used_range.as_deref(), sheet.max_row, sheet.max_col) {
            (None, None, None) => {
                assert!(
                    sheet.cells.is_empty(),
                    "sheet with no used_range/bounds emitted {} cells",
                    sheet.cells.len()
                );
                None
            }
            (Some(used_range), Some(max_row), Some(max_col)) => {
                let (start_ref, end_ref) = used_range
                    .split_once(':')
                    .expect("used_range must have start:end form");
                let (min_row, min_col) =
                    parse_a1_ref(start_ref).expect("used_range start must be a valid A1 reference");
                let (end_row, end_col) =
                    parse_a1_ref(end_ref).expect("used_range end must be a valid A1 reference");
                assert_eq!(
                    (end_row, end_col),
                    (max_row, max_col),
                    "used_range end disagreed with (max_row, max_col): {used_range:?}"
                );
                assert!(
                    min_row <= max_row && min_col <= max_col,
                    "used_range start exceeded end: {used_range:?}"
                );
                Some((min_row, min_col, max_row, max_col))
            }
            other => {
                panic!("used_range, max_row, and max_col must agree on presence: {other:?}")
            }
        };
        let mut emitted_bounds: Option<(usize, usize, usize, usize)> = None;
        for cell in &sheet.cells {
            assert_eq!(
                parse_a1_ref(&cell.reference),
                Some((cell.row, cell.col)),
                "cell.reference {:?} disagreed with 0-based ({}, {})",
                cell.reference,
                cell.row,
                cell.col
            );
            if let Some((min_row, min_col, max_row, max_col)) = sheet_bounds {
                assert!(
                    cell.row >= min_row && cell.row <= max_row,
                    "cell row {} fell outside sheet row bounds {}..={}",
                    cell.row,
                    min_row,
                    max_row
                );
                assert!(
                    cell.col >= min_col && cell.col <= max_col,
                    "cell col {} fell outside sheet col bounds {}..={}",
                    cell.col,
                    min_col,
                    max_col
                );
                emitted_bounds = Some(match emitted_bounds {
                    Some((er_min, ec_min, er_max, ec_max)) => (
                        er_min.min(cell.row),
                        ec_min.min(cell.col),
                        er_max.max(cell.row),
                        ec_max.max(cell.col),
                    ),
                    None => (cell.row, cell.col, cell.row, cell.col),
                });
            }
            assert!(
                matches!(
                    cell.kind,
                    "number"
                        | "string"
                        | "boolean"
                        | "error"
                        | "date"
                        | "datetime"
                        | "time"
                        | "duration"
                        | "empty"
                ),
                "xlsx cell kind escaped the vocabulary: {:?}",
                cell.kind
            );
            if let Some(format) = &cell.number_format {
                assert!(
                    format.chars().count() <= MAX_XLSX_NUMBER_FORMAT_CHARS,
                    "number format over the cap reached the payload"
                );
                text_bytes = text_bytes.saturating_add(format.len());
            }
            if let Some(XlsxScalar::Text(text)) = &cell.value {
                charge_bounded_field(text, "cell.value", &mut text_bytes);
            }
            if let Some(formula) = &cell.formula {
                charge_bounded_field(formula, "cell.formula", &mut text_bytes);
            }
            any_item_truncated |= cell.value_truncated || cell.formula_truncated;
            match cell.kind {
                "date" | "datetime" | "time" | "duration" => {
                    match (&cell.value, cell.raw_serial) {
                        (Some(XlsxScalar::Text(value)), _) => {
                            temporal_iso::assert_strict_iso(cell.kind, value);
                        }
                        (Some(other), _) => {
                            panic!("a {} cell must carry ISO text, not {other:?}", cell.kind)
                        }
                        // The file's number is not a calendar value Excel can
                        // represent (the phantom 1900-02-29 included), so the
                        // serial is kept verbatim and no value is invented.
                        (None, Some(_)) => {}
                        (None, None) => panic!(
                            "a {} cell carries neither a value nor a raw serial",
                            cell.kind
                        ),
                    }
                    assert!(
                        !cell.value_truncated,
                        "a {} value is bounded by construction and never truncated",
                        cell.kind
                    );
                }
                _ => {
                    // The serial is kept verbatim, so a non-finite `<v>NaN</v>`
                    // is legal here (refused as a calendar value, still the
                    // file's number).
                    assert!(
                        cell.raw_serial.is_none(),
                        "raw serial leaked onto a {} cell",
                        cell.kind
                    );
                }
            }
        }
        if !xlsx.entries_truncated
            && let Some(expected_bounds) = sheet_bounds
        {
            assert_eq!(
                emitted_bounds,
                Some(expected_bounds),
                "untruncated sheet bounds disagreed with emitted cells"
            );
        }
    }
    if any_item_truncated {
        assert!(
            xlsx.text_truncated,
            "per-item truncation flag set without XlsxStructure.text_truncated"
        );
    }
    assert!(
        total_entries <= MAX_STRUCTURE_ENTRIES,
        "emitted entries exceeded MAX_STRUCTURE_ENTRIES ({MAX_STRUCTURE_ENTRIES}): {total_entries}"
    );
    assert!(
        text_bytes <= MAX_XLSX_STRUCTURE_TEXT_BYTES,
        "emitted text exceeded the cumulative byte budget: {text_bytes}"
    );
}
