//! Non-PDF document conversion, inspection, sniffing, and bounded-read
//! surfaces never panic on arbitrary bytes.
//!
//! Every format is dispatched explicitly through [`NonPdfFormat`], excluding
//! PDF so `pdf_oxide` is never invoked here (including when `sniff(data)`
//! reports `"pdf"`). Errors are expected on malformed or unrecognized
//! payloads; only panics, crashes, or contract violations are bugs.

#![no_main]

use std::io::Cursor;

use arbitrary::Arbitrary;
use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    Backend, ConvertOptions, DEFAULT_XLSX_CELL_CHARS, Kind, MAX_XLSX_NUMBER_FORMAT_CHARS,
    MAX_XLSX_STRUCTURE_TEXT_BYTES, StructureOptions, StructurePayload, XlsxScalar, XlsxStructure,
    document_structure, html_extract, html_title, probe_structure_capability, read_bounded_into,
    sniff, to_markdown_with, to_text_with,
};

#[path = "temporal_iso.rs"]
mod temporal_iso;

const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_TITLE_CHARS: usize = 256;
const READ_CHUNK_BYTES: usize = 64 * 1024;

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
        }
    }
}

/// Exhaustive over `Kind` so any new document format added to `documents_impl`
/// forces an explicit structure-capability decision here.
const fn kind_supports_structure(kind: Kind) -> bool {
    match kind {
        Kind::Html | Kind::Docx | Kind::Excel => true,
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

#[derive(Arbitrary, Debug)]
struct Input {
    format: NonPdfFormat,
    ceiling: u16,
    data: Vec<u8>,
}

fuzz_target!(|input: Input| {
    if input.data.len() > MAX_INPUT_BYTES {
        return;
    }
    let data = input.data.as_slice();

    // 1. Sniffing never panics and is deterministic. We never feed sniff's
    //    result (or `format = None`) into conversion so PDF bytes never reach
    //    `pdf_oxide`.
    let sniffed = sniff(data);
    assert_eq!(sniffed, sniff(data), "sniff must be deterministic");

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
        {
            if let StructurePayload::Xlsx(xlsx) = report.payload {
                assert_xlsx_structure_contract(&xlsx);
            }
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
});

/// The XLSX structure payload's contract on whatever workbook the bytes happen
/// to make: a closed cell-kind vocabulary, per-cell text capped at
/// `DEFAULT_XLSX_CELL_CHARS`, cumulative emitted cell text inside
/// `MAX_XLSX_STRUCTURE_TEXT_BYTES`, number formats inside their cap, a raw
/// serial only on a numeric temporal cell, and every temporal value strict
/// ISO-8601.
fn assert_xlsx_structure_contract(xlsx: &XlsxStructure) {
    let mut text_bytes = 0usize;
    for sheet in &xlsx.sheets {
        for cell in &sheet.cells {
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
            }
            if let Some(XlsxScalar::Text(text)) = &cell.value {
                let codepoints = text.chars().count();
                assert!(
                    codepoints <= DEFAULT_XLSX_CELL_CHARS,
                    "cell text over the per-cell cap reached the payload: {codepoints} codepoints"
                );
                text_bytes += text.len();
            }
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
    }
    assert!(
        text_bytes <= MAX_XLSX_STRUCTURE_TEXT_BYTES,
        "emitted cell text exceeded the cumulative byte budget: {text_bytes}"
    );
}
