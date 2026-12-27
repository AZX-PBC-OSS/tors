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
    Backend, ConvertOptions, DEFAULT_STRUCTURE_FIELD_CHARS, DEFAULT_XLSX_CELL_CHARS, Kind,
    MAX_STRUCTURE_ENTRIES, MAX_STRUCTURE_TEXT_BYTES, MAX_XLSX_NUMBER_FORMAT_CHARS,
    MAX_XLSX_STRUCTURE_TEXT_BYTES, OdfScalar, OdtStructure, PptxStructure, StructureOptions,
    StructurePayload, XlsxScalar, XlsxStructure, document_structure, has_macros, html_extract,
    html_title, probe_structure_capability, read_bounded_into, sniff, to_markdown_with,
    to_text_with,
};

#[path = "temporal_iso.rs"]
mod temporal_iso;
#[path = "vtt_invariants.rs"]
mod vtt_invariants;

const MAX_INPUT_BYTES: usize = 16 * 1024;
const MAX_TITLE_CHARS: usize = 256;
const READ_CHUNK_BYTES: usize = 64 * 1024;
/// Committed XLSX seed framed for [`Input`] (`<u32 LE selector><u16 LE ceiling><raw ZIP>`).
/// Do not drop a raw ZIP (`PK\x03\x04`) into `fuzz/seeds/documents_nonpdf/`:
/// its leading bytes (`0x04034b50`) decode as variant 0 (`NonPdfFormat::Html`),
/// silently bypassing the XLSX lane. Validated once at startup by `verify_xlsx_seed`.
const XLSX_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/xlsx_temporal_structure");
/// Committed PPTX seed, framed the same 6 bytes: selector 7
/// (`NonPdfFormat::Pptx`), the payload length, then the raw ZIP. Validated once
/// at startup by `verify_pptx_seed`.
const PPTX_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/pptx_structure");
/// Committed ODF seeds, framed the same 6 bytes: selector 9
/// (`NonPdfFormat::Odt`), 10 (`Ods`), and 11 (`Odp`), each followed by the raw
/// ZIP. Validated once at startup by `verify_odf_seed`.
const ODT_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/odt_structure");
const ODS_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/ods_structure");
const ODP_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/odp_structure");
/// Committed WebVTT and SRT transcript seeds, framed the same 6 bytes:
/// selector 16 (`NonPdfFormat::Vtt`) and 17 (`NonPdfFormat::Srt`), then the
/// raw transcript payload. Validated once at startup by
/// `verify_transcript_seed`.
const VTT_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/vtt_structure");
const SRT_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/srt_structure");
/// Committed macro-bearing ZIP/OLE seeds framed the same 6 bytes; their
/// payloads drive `has_macros` in every fuzz iteration and are validated once
/// at startup by `verify_macro_seed`.
const OLE_MACRO_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/ole_macro_workbook");
const ZIP_MACRO_SEED: &[u8] = include_bytes!("../seeds/documents_nonpdf/zip_macro_docx");

#[derive(Arbitrary, Clone, Copy, Debug, PartialEq, Eq)]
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
    Vtt,
    Srt,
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
            Self::Vtt => "vtt",
            Self::Srt => "srt",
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
            Self::Vtt => Kind::Vtt,
            Self::Srt => Kind::Srt,
        }
    }

    /// Exhaustive over `NonPdfFormat` so any new non-PDF fuzz format forces an
    /// explicit structure-capability decision here while `Kind` stays
    /// `#[non_exhaustive]` downstream.
    const fn supports_structure(self) -> bool {
        match self {
            Self::Html
            | Self::Xhtml
            | Self::Docx
            | Self::Xlsx
            | Self::Xls
            | Self::Pptx
            | Self::Msg
            | Self::Odt
            | Self::Ods
            | Self::Odp
            | Self::Vtt
            | Self::Srt => true,
            Self::Doc | Self::Ppt | Self::Rtf | Self::Epub | Self::Csv | Self::Tsv => false,
        }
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

fuzz_target!(init: {
    verify_xlsx_seed();
    verify_pptx_seed();
    verify_pptx_entry_accounting();
    verify_odf_seed(ODT_SEED, NonPdfFormat::Odt);
    verify_odf_seed(ODS_SEED, NonPdfFormat::Ods);
    verify_odf_seed(ODP_SEED, NonPdfFormat::Odp);
    verify_transcript_seed(VTT_SEED, NonPdfFormat::Vtt);
    verify_transcript_seed(SRT_SEED, NonPdfFormat::Srt);
    verify_macro_seed(OLE_MACRO_SEED, "ole_macro_workbook");
    verify_macro_seed(ZIP_MACRO_SEED, "zip_macro_docx");
}, |input: Input<'_>| {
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
    assert!(
        xlsx.tabs.iter().any(|tab| tab.kind == "worksheet"),
        "committed XLSX seed must exercise tab marshalling"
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
    if input.format.supports_structure() {
        let opts = StructureOptions::default();
        if let Ok(report) =
            document_structure(data.to_vec(), None, Some(fmt_name), Backend::Auto, &opts)
        {
            match report.payload {
                StructurePayload::Xlsx(xlsx) => assert_xlsx_structure_contract(&xlsx),
                StructurePayload::Pptx(pptx) => assert_pptx_structure_contract(&pptx),
                StructurePayload::Odt(odt) => assert_odt_structure_contract(&odt),
                StructurePayload::Ods(ods) => assert_ods_structure_contract(&ods),
                StructurePayload::Odp(odp) => assert_odp_structure_contract(&odp),
                StructurePayload::Vtt(vtt) => {
                    assert_eq!(
                        report.format, fmt_name,
                        "transcript structure report format drifted from {fmt_name:?}"
                    );
                    vtt_invariants::assert_structure_contract(&vtt, fmt_name);
                }
                _ => {}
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
}

/// Assert a bounded metadata field respects the shared 32,768-scalar-value cap
/// and charge its UTF-8 byte length against the cumulative payload budget.
fn charge_metadata_field(text: &str, label: &str, text_bytes: &mut usize) {
    assert!(
        text.chars().count() <= DEFAULT_STRUCTURE_FIELD_CHARS,
        "{label} exceeded the per-field cap: {} scalars",
        text.chars().count()
    );
    *text_bytes = text_bytes.saturating_add(text.len());
}

/// Verify once at fuzzer startup that a committed ODF seed decodes through
/// `Arbitrary` into its selected format, reaches `document_structure`, and
/// satisfies the ODF contract with a few parse sentinels.
fn verify_odf_seed(seed: &[u8], format: NonPdfFormat) {
    let seed_input = Input::arbitrary_take_rest(Unstructured::new(seed))
        .expect("committed ODF seed must decode via Arbitrary");
    assert_eq!(
        seed_input.format, format,
        "committed ODF seed selects the wrong NonPdfFormat"
    );
    assert_eq!(
        seed_input.data,
        &seed[6..],
        "committed ODF seed must borrow the contiguous ZIP payload after the 6-byte header"
    );
    assert_eq!(
        usize::from(seed_input.ceiling),
        seed_input.data.len(),
        "committed ODF seed ceiling must match payload length"
    );
    let report = document_structure(
        seed_input.data.to_vec(),
        None,
        Some(format.as_str()),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .expect("committed ODF seed must parse through document_structure");
    match report.payload {
        StructurePayload::Odt(odt) => {
            assert!(
                odt.blocks.iter().any(|block| block.kind == "heading"),
                "committed ODT seed must exercise heading marshalling"
            );
            assert!(
                odt.blocks.iter().any(|block| !block.links.is_empty()),
                "committed ODT seed must exercise link marshalling"
            );
            assert!(
                !odt.footnotes.is_empty() && !odt.comments.is_empty(),
                "committed ODT seed must exercise note and comment marshalling"
            );
            assert_odt_structure_contract(&odt);
        }
        StructurePayload::Ods(ods) => {
            assert!(
                ods.sheets
                    .iter()
                    .any(|sheet| sheet.name.as_deref() == Some("units")),
                "committed ODS seed must exercise sheet marshalling"
            );
            assert_ods_structure_contract(&ods);
        }
        StructurePayload::Odp(odp) => {
            assert!(
                odp.slides.len() >= 2 && odp.slides.iter().any(|slide| !slide.notes.is_empty()),
                "committed ODP seed must exercise slide and note marshalling"
            );
            assert_odp_structure_contract(&odp);
        }
        _ => panic!("committed ODF seed returned a non-ODF payload"),
    }
}

/// Verify once at fuzzer startup that a committed VTT/SRT transcript seed
/// decodes through `Arbitrary` into its selected `NonPdfFormat`, borrows the
/// payload after the 6-byte header, reaches `document_structure`, exercises
/// its dialect markers, and satisfies the full transcript contract.
fn verify_transcript_seed(seed: &[u8], format: NonPdfFormat) {
    let seed_input = Input::arbitrary_take_rest(Unstructured::new(seed))
        .expect("committed transcript seed must decode via Arbitrary");
    assert_eq!(
        seed_input.format, format,
        "committed transcript seed selects the wrong NonPdfFormat"
    );
    assert_eq!(
        seed_input.data,
        &seed[6..],
        "committed transcript seed must borrow the contiguous payload after the 6-byte header"
    );
    assert_eq!(
        usize::from(seed_input.ceiling),
        seed_input.data.len(),
        "committed transcript seed ceiling must match payload length"
    );
    let report = document_structure(
        seed_input.data.to_vec(),
        None,
        Some(format.as_str()),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .expect("committed transcript seed must parse through document_structure");
    assert_eq!(report.format, format.as_str());
    let StructurePayload::Vtt(vtt) = report.payload else {
        panic!("committed transcript seed returned a non-Vtt payload");
    };
    assert!(
        !vtt.cues.is_empty(),
        "committed transcript seed must exercise cue marshalling"
    );
    if matches!(format, NonPdfFormat::Vtt) {
        assert!(
            vtt.header.is_some(),
            "committed VTT seed must exercise header marshalling"
        );
        assert!(
            !vtt.notes.is_empty(),
            "committed VTT seed must exercise NOTE marshalling"
        );
        assert!(
            vtt.cues.iter().any(|cue| !cue.speakers.is_empty()),
            "committed VTT seed must exercise voice speaker marshalling"
        );
        assert!(
            !vtt.unreadable_parts.is_empty(),
            "committed VTT seed must exercise diagnostic marshalling"
        );
    } else {
        assert!(
            vtt.header.is_none() && vtt.notes.is_empty(),
            "committed SRT seed must not carry WebVTT header or notes"
        );
        assert!(
            vtt.cues.iter().all(|cue| cue.speakers.is_empty()),
            "committed SRT seed must not infer speakers"
        );
    }
    vtt_invariants::assert_structure_contract(&vtt, format.as_str());
}

/// Verify once at fuzzer startup that a committed macro-bearing container
/// seed decodes through `Arbitrary`, borrows its payload after the 6-byte
/// header, and still exercises `has_macros`.
fn verify_macro_seed(seed: &[u8], name: &str) {
    let seed_input = Input::arbitrary_take_rest(Unstructured::new(seed))
        .expect("committed macro seed must decode via Arbitrary");
    assert_eq!(
        seed_input.data,
        &seed[6..],
        "committed macro seed {name} must borrow the payload after the 6-byte header"
    );
    assert_eq!(
        usize::from(seed_input.ceiling),
        seed_input.data.len(),
        "committed macro seed {name} ceiling must match payload length"
    );
    assert!(
        has_macros(seed_input.data)
            .unwrap_or_else(|err| panic!("committed macro seed {name} has_macros failed: {err}")),
        "committed macro seed {name} must contain macros"
    );
}

/// The ODF block kind vocabulary.
const ODF_BLOCK_KINDS: [&str; 7] = [
    "heading",
    "paragraph",
    "list",
    "list_item",
    "table",
    "frame",
    "group",
];

fn assert_odf_block_contract(
    block: &tors::documents_impl::OdfBlock,
    text_bytes: &mut usize,
    entries: &mut usize,
) {
    assert!(
        ODF_BLOCK_KINDS.contains(&block.kind),
        "ODF block kind escaped the vocabulary: {:?}",
        block.kind
    );
    *entries = entries.saturating_add(1);
    *text_bytes = text_bytes.saturating_add(block.text.len());
    if let Some(style) = &block.style_name {
        charge_metadata_field(style, "odf block.style_name", text_bytes);
    }
    for link in &block.links {
        *entries = entries.saturating_add(1);
        *text_bytes = text_bytes.saturating_add(link.text.len());
        for text in [link.href.as_ref(), link.title.as_ref()]
            .into_iter()
            .flatten()
        {
            charge_metadata_field(text, "odf link metadata", text_bytes);
        }
    }
    for image in &block.images {
        *entries = entries.saturating_add(1);
        for text in [
            image.href.as_ref(),
            image.name.as_ref(),
            image.alt_text.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            charge_metadata_field(text, "odf image metadata", text_bytes);
        }
    }
    if let Some(table) = &block.table {
        assert_eq!(block.kind, "table", "only a table block carries a table");
        assert_odf_table_contract(table, text_bytes, entries);
    } else {
        assert_ne!(block.kind, "table", "a table block must carry its grid");
    }
}

fn assert_odf_table_contract(
    table: &tors::documents_impl::OdfTable,
    text_bytes: &mut usize,
    entries: &mut usize,
) {
    *entries = entries.saturating_add(1);
    if let Some(name) = &table.name {
        charge_metadata_field(name, "odf table.name", text_bytes);
    }
    assert!(table.rows <= 1_048_576, "odf table rows escaped the clamp");
    assert!(table.cols <= 1_048_576, "odf table cols escaped the clamp");
    assert!(table.header_rows <= 1_048_576);
    for cell in &table.cells {
        *entries = entries.saturating_add(1);
        assert!(
            cell.row < table.rows && cell.col < table.cols,
            "odf cell ({}, {}) fell outside its {}x{} grid",
            cell.row,
            cell.col,
            table.rows,
            table.cols
        );
        assert!(cell.row_span >= 1 && cell.col_span >= 1);
        assert!(
            cell.row.saturating_add(cell.row_span) <= table.rows,
            "odf row span escaped its grid"
        );
        assert!(
            cell.col.saturating_add(cell.col_span) <= table.cols,
            "odf column span escaped its grid"
        );
        *text_bytes = text_bytes.saturating_add(cell.text.len());
        if let OdfScalar::Text(value) = &cell.value {
            charge_metadata_field(value, "odf cell.value", text_bytes);
        }
        if let Some(formula) = &cell.formula {
            charge_metadata_field(formula, "odf cell.formula", text_bytes);
        }
    }
}

fn odf_payload_contract(unreadable_parts: &[String], text_bytes: &mut usize, entries: &mut usize) {
    for part in unreadable_parts {
        *entries = entries.saturating_add(1);
        charge_metadata_field(part, "odf unreadable_parts", text_bytes);
    }
}

fn assert_odf_budget(entries: usize, text_bytes: usize) {
    assert!(
        entries <= MAX_STRUCTURE_ENTRIES,
        "emitted ODF entries exceeded MAX_STRUCTURE_ENTRIES ({MAX_STRUCTURE_ENTRIES}): {entries}"
    );
    assert!(
        text_bytes <= MAX_STRUCTURE_TEXT_BYTES,
        "emitted ODF text exceeded the cumulative byte budget: {text_bytes}"
    );
}

fn assert_odt_structure_contract(odt: &OdtStructure) {
    let mut text_bytes = 0usize;
    let mut entries = 0usize;
    odf_payload_contract(&odt.unreadable_parts, &mut text_bytes, &mut entries);
    for block in odt
        .blocks
        .iter()
        .chain(&odt.footnotes)
        .chain(&odt.endnotes)
        .chain(&odt.comments)
    {
        assert_odf_block_contract(block, &mut text_bytes, &mut entries);
    }
    assert_odf_budget(entries, text_bytes);
}

fn assert_ods_structure_contract(ods: &tors::documents_impl::OdsStructure) {
    let mut text_bytes = 0usize;
    let mut entries = 0usize;
    odf_payload_contract(&ods.unreadable_parts, &mut text_bytes, &mut entries);
    for sheet in &ods.sheets {
        assert_odf_table_contract(sheet, &mut text_bytes, &mut entries);
    }
    assert_odf_budget(entries, text_bytes);
}

fn assert_odp_structure_contract(odp: &tors::documents_impl::OdpStructure) {
    let mut text_bytes = 0usize;
    let mut entries = 0usize;
    odf_payload_contract(&odp.unreadable_parts, &mut text_bytes, &mut entries);
    for (index, slide) in odp.slides.iter().enumerate() {
        assert_eq!(
            slide.index, index,
            "odp slide indices must be document order"
        );
        entries = entries.saturating_add(1);
        if let Some(name) = &slide.name {
            charge_metadata_field(name, "odp slide.name", &mut text_bytes);
        }
        for block in slide
            .blocks
            .iter()
            .chain(&slide.notes)
            .chain(&slide.comments)
        {
            assert_odf_block_contract(block, &mut text_bytes, &mut entries);
        }
    }
    assert_odf_budget(entries, text_bytes);
}

/// Assert a bounded metadata field respects `DEFAULT_XLSX_CELL_CHARS` and charge its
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
/// across defined names, tab/chartsheet/unreadable-sheet/unreadable-part
/// names, sheet headers, merged ranges, hyperlinks, comments, cell values,
/// cell formulas, and per-cell number formats inside
/// `MAX_XLSX_STRUCTURE_TEXT_BYTES`,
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
        .saturating_add(xlsx.tabs.len())
        .saturating_add(xlsx.unreadable_sheets.len())
        .saturating_add(xlsx.unreadable_parts.len())
        .saturating_add(xlsx.defined_names.len());

    for tab in &xlsx.tabs {
        charge_bounded_field(&tab.name, "xlsx.tabs", &mut text_bytes);
        assert!(
            matches!(
                tab.kind,
                "worksheet" | "macro" | "chart" | "dialog" | "unreadable" | "unknown"
            ),
            "xlsx tab kind escaped the vocabulary: {:?}",
            tab.kind
        );
    }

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

/// The entry invariant at a boundary a small seed cannot reach: one slide plus
/// 100,000 shapes is inside the 200,000-entry cap. This catches charging the
/// slide's shape list once at the slide and then again at each shape.
fn verify_pptx_entry_accounting() {
    let mut slide = tors::documents_impl::PptxSlide::default();
    slide.shapes = (0..100_000)
        .map(|index| {
            let mut shape = tors::documents_impl::PptxShape::default();
            shape.index = index;
            shape.kind = "shape";
            shape
        })
        .collect();
    let mut deck = PptxStructure::default();
    deck.slides = vec![slide];
    assert_pptx_structure_contract(&deck);
}

/// Verify once at fuzzer startup that the committed PPTX seed decodes through
/// `Arbitrary` into `NonPdfFormat::Pptx` with its contiguous raw ZIP payload,
/// reaches `document_structure`, exercises the payload's shape and table
/// classes, and satisfies the full PPTX structure contract.
fn verify_pptx_seed() {
    let seed_input = Input::arbitrary_take_rest(Unstructured::new(PPTX_SEED))
        .expect("committed PPTX seed must decode via Arbitrary");
    assert!(
        matches!(seed_input.format, NonPdfFormat::Pptx),
        "committed PPTX seed must select NonPdfFormat::Pptx, got {:?}",
        seed_input.format
    );
    assert_eq!(
        seed_input.data,
        &PPTX_SEED[6..],
        "committed PPTX seed must borrow the contiguous ZIP payload after the 6-byte header"
    );
    assert_eq!(
        usize::from(seed_input.ceiling),
        seed_input.data.len(),
        "committed PPTX seed ceiling must match payload length"
    );
    let report = document_structure(
        seed_input.data.to_vec(),
        None,
        Some(seed_input.format.as_str()),
        Backend::Auto,
        &StructureOptions::default(),
    )
    .expect("committed PPTX seed must parse through document_structure");
    let StructurePayload::Pptx(pptx) = report.payload else {
        panic!("committed PPTX seed did not return a Pptx payload");
    };
    let paragraphs: Vec<&str> = pptx
        .slides
        .iter()
        .flat_map(|slide| slide.shapes.iter())
        .flat_map(|shape| shape.paragraphs.iter())
        .map(|paragraph| paragraph.text.as_str())
        .collect();
    assert!(
        paragraphs.contains(&"Seed Deck"),
        "committed PPTX seed must exercise paragraph marshalling: {paragraphs:?}"
    );
    assert!(
        pptx.slides
            .iter()
            .any(|slide| slide.notes.iter().any(|note| note.text == "seed note")),
        "committed PPTX seed must exercise note marshalling"
    );
    let table = pptx
        .slides
        .iter()
        .flat_map(|slide| slide.shapes.iter())
        .find_map(|shape| shape.table.as_ref())
        .expect("committed PPTX seed must exercise table-cell marshalling");
    assert_eq!(
        table.cols, 3,
        "committed PPTX seed must carry the canonical 3-column horizontal merge"
    );
    assert_eq!(
        table
            .cells
            .iter()
            .map(|cell| (
                cell.row,
                cell.col,
                cell.col_span,
                cell.h_merge,
                cell.text.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![
            (0, 0, 2, false, "cell"),
            (0, 1, 1, true, ""),
            (0, 2, 1, false, "after"),
        ],
        "committed PPTX seed must carry the canonical horizontal merge: a gridSpan=2 \
         origin, its paired hMerge continuation, and the cell after the merge"
    );
    assert_pptx_structure_contract(&pptx);
}

/// The PPTX structure payload's contract on whatever deck the bytes happen to
/// make: the closed shape/paragraph/list vocabularies, a flattened preorder
/// whose `parent` always precedes the shape, slide indices in presentation
/// order, the full table placement contract on every emitted table, every
/// bounded metadata field inside the shared per-field cap, total admitted
/// entries inside `MAX_STRUCTURE_ENTRIES`, and cumulative emitted text inside
/// `MAX_STRUCTURE_TEXT_BYTES`.
fn assert_pptx_structure_contract(pptx: &PptxStructure) {
    let mut text_bytes = 0usize;
    let mut total_entries = pptx.unreadable_parts.len();
    for part in &pptx.unreadable_parts {
        charge_metadata_field(part, "pptx.unreadable_parts", &mut text_bytes);
    }
    for (slide_index, slide) in pptx.slides.iter().enumerate() {
        assert_eq!(
            slide.index, slide_index,
            "slide indices must be presentation order"
        );
        total_entries = total_entries.saturating_add(1);
        if let Some(name) = &slide.name {
            charge_metadata_field(name, "pptx slide.name", &mut text_bytes);
        }
        if let Some(damage) = &slide.damage {
            charge_metadata_field(damage, "pptx slide.damage", &mut text_bytes);
        }
        for (shape_index, shape) in slide.shapes.iter().enumerate() {
            assert_eq!(
                shape.index, shape_index,
                "shape indices must be the flattened preorder"
            );
            assert!(
                shape.parent.is_none_or(|parent| parent < shape_index),
                "a shape's parent must precede it (shape {shape_index}, parent {:?})",
                shape.parent
            );
            assert!(
                matches!(
                    shape.kind,
                    "shape"
                        | "picture"
                        | "group"
                        | "table"
                        | "graphic"
                        | "connector"
                        | "ole_object"
                ),
                "pptx shape kind escaped the vocabulary: {:?}",
                shape.kind
            );
            total_entries = total_entries.saturating_add(1);
            for text in [&shape.name, &shape.alt_text, &shape.placeholder]
                .into_iter()
                .flatten()
            {
                charge_metadata_field(text, "pptx shape metadata", &mut text_bytes);
            }
            if let Some(link) = &shape.link {
                assert_pptx_link_contract(link, &mut text_bytes);
                total_entries = total_entries.saturating_add(1);
            }
            if let Some(image) = &shape.image {
                total_entries = total_entries.saturating_add(1);
                for text in [&image.relationship_id, &image.file_ext, &image.link_target]
                    .into_iter()
                    .flatten()
                {
                    charge_metadata_field(text, "pptx image metadata", &mut text_bytes);
                }
            }
            for paragraph in &shape.paragraphs {
                assert_pptx_paragraph_contract(paragraph, &mut text_bytes, &mut total_entries);
            }
            if let Some(table) = &shape.table {
                assert_eq!(
                    shape.kind, "table",
                    "only a table shape carries a table payload"
                );
                assert_pptx_table_contract(table, &mut text_bytes, &mut total_entries);
            }
        }
        for note in &slide.notes {
            assert_pptx_paragraph_contract(note, &mut text_bytes, &mut total_entries);
        }
        for comment in &slide.comments {
            total_entries = total_entries.saturating_add(1);
            if let Some(author) = &comment.author {
                charge_metadata_field(author, "pptx comment.author", &mut text_bytes);
            }
            // A comment body is user-visible text: the cumulative budget
            // bounds it, never the metadata field cap.
            text_bytes = text_bytes.saturating_add(comment.text.len());
        }
    }
    assert!(
        total_entries <= MAX_STRUCTURE_ENTRIES,
        "emitted PPTX entries exceeded MAX_STRUCTURE_ENTRIES ({MAX_STRUCTURE_ENTRIES}): \
         {total_entries}"
    );
    assert!(
        text_bytes <= MAX_STRUCTURE_TEXT_BYTES,
        "emitted PPTX text exceeded the cumulative byte budget: {text_bytes}"
    );
}

/// The widest span a table cell can declare: the table builder clamps to the
/// same limit (kept local here because that constant is `pub(super)`).
const MAX_PPTX_SPAN: usize = 1_000;

/// The placement contract every emitted table satisfies, checked per table:
/// cells stay in row-major strict column order and inside their grid, spans
/// stay in the builder's clamp window, every cell's declared extent ends
/// inside `cols`, every `h_merge` continuation takes the row's next physical
/// cell slot (column 0 at the start of a row, or `prev_col + 1` after an
/// earlier cell in the same row), a row's non-continuation origins never
/// overlap an earlier non-continuation span, `cols` is exactly the widest cell
/// extent (zero exactly when the table has no cells), no row carries more
/// cells than its columns fit, and a sparse table's `cols` stays within one
/// clamp width per emitted cell. Together these rule out row-order
/// regressions, span-clamp escapes, shifted continuations, overlapping
/// non-continuation origins, and inflated `cols`.
fn assert_pptx_table_contract(
    table: &tors::documents_impl::PptxTable,
    text_bytes: &mut usize,
    total_entries: &mut usize,
) {
    *total_entries = total_entries.saturating_add(1 + table.cells.len());
    let mut previous: Option<(usize, usize)> = None;
    let mut row_origin_end = 0usize;
    let mut max_row_cells = 0usize;
    let mut row_cells = 0usize;
    let mut max_col_extent = 0usize;
    for cell in &table.cells {
        if let Some((prev_row, prev_col)) = previous {
            assert!(
                cell.row > prev_row || (cell.row == prev_row && cell.col > prev_col),
                "pptx table cells must stay in row-major strict column order: \
                 ({}, {}) followed ({}, {})",
                prev_row,
                prev_col,
                cell.row,
                cell.col
            );
        }
        if previous.is_none_or(|(prev_row, _)| prev_row != cell.row) {
            row_origin_end = 0;
            max_row_cells = max_row_cells.max(row_cells);
            row_cells = 0;
        }
        assert!(
            cell.row < table.rows && cell.col < table.cols,
            "pptx cell ({}, {}) fell outside its {}x{} grid",
            cell.row,
            cell.col,
            table.rows,
            table.cols
        );
        assert!(
            (1..=MAX_PPTX_SPAN).contains(&cell.row_span)
                && (1..=MAX_PPTX_SPAN).contains(&cell.col_span),
            "pptx cell span escaped the builder's clamp: row_span {} col_span {}",
            cell.row_span,
            cell.col_span
        );
        assert!(
            cell.col.saturating_add(cell.col_span) <= table.cols,
            "pptx cell extent escaped its grid: {} + {} of {}",
            cell.col,
            cell.col_span,
            table.cols
        );
        if cell.h_merge {
            let next_slot = match previous {
                Some((prev_row, prev_col)) if prev_row == cell.row => prev_col.saturating_add(1),
                _ => 0,
            };
            assert_eq!(
                cell.col, next_slot,
                "pptx h_merge continuation cell ({}, {}) skipped its next physical slot {}",
                cell.row, cell.col, next_slot
            );
        } else {
            assert!(
                cell.col >= row_origin_end,
                "pptx non-continuation cell ({}, {}) overlapped the row's earlier \
                 non-continuation spans (covering until {})",
                cell.row,
                cell.col,
                row_origin_end
            );
            row_origin_end = cell.col.saturating_add(cell.col_span);
        }
        max_col_extent = max_col_extent.max(cell.col.saturating_add(cell.col_span));
        row_cells = row_cells.saturating_add(1);
        previous = Some((cell.row, cell.col));
        *text_bytes = text_bytes.saturating_add(cell.text.len());
        for link in &cell.links {
            assert_pptx_link_contract(link, text_bytes);
            *total_entries = total_entries.saturating_add(1);
        }
    }
    max_row_cells = max_row_cells.max(row_cells);
    assert_eq!(
        table.cols, max_col_extent,
        "pptx table cols must be the widest cell extent: cols {} vs extent {}",
        table.cols, max_col_extent
    );
    assert_eq!(
        table.cols == 0,
        table.cells.is_empty(),
        "pptx table cols must be zero exactly when the table has no cells"
    );
    assert!(
        max_row_cells <= table.cols,
        "pptx table row carried {} cells, more than its {} columns fit",
        max_row_cells,
        table.cols
    );
    assert!(
        table.cols <= table.cells.len().saturating_mul(MAX_PPTX_SPAN),
        "pptx table cols {} exceeded one clamp width per emitted cell ({})",
        table.cols,
        table.cells.len()
    );
}

fn assert_pptx_paragraph_contract(
    paragraph: &tors::documents_impl::PptxParagraph,
    text_bytes: &mut usize,
    total_entries: &mut usize,
) {
    assert!(
        matches!(paragraph.kind, "paragraph" | "list_item"),
        "pptx paragraph kind escaped the vocabulary: {:?}",
        paragraph.kind
    );
    assert!(
        matches!(
            paragraph.list_format,
            None | Some("char" | "auto_num" | "picture")
        ),
        "pptx list_format escaped the vocabulary: {:?}",
        paragraph.list_format
    );
    *total_entries = total_entries.saturating_add(1 + paragraph.links.len());
    *text_bytes = text_bytes.saturating_add(paragraph.text.len());
    if let Some(marker) = &paragraph.marker {
        charge_metadata_field(marker, "pptx paragraph.marker", text_bytes);
    }
    for link in &paragraph.links {
        assert_pptx_link_contract(link, text_bytes);
    }
}

fn assert_pptx_link_contract(link: &tors::documents_impl::PptxLink, text_bytes: &mut usize) {
    assert!(
        link.href.is_some() != link.anchor.is_some(),
        "a pptx link names exactly one target (href {:?}, anchor {:?})",
        link.href,
        link.anchor
    );
    // A link's text is prose (the runs carrying it), bounded by the cumulative
    // budget alone; its target fields are metadata and take the field cap.
    *text_bytes = text_bytes.saturating_add(link.text.len());
    for text in [
        link.href.as_ref(),
        link.anchor.as_ref(),
        link.tooltip.as_ref(),
    ]
    .into_iter()
    .flatten()
    {
        charge_metadata_field(text, "pptx link metadata", text_bytes);
    }
}
