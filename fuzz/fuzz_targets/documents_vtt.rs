//! Native WebVTT/SRT sniffing, conversion, and structure extraction never
//! panic, diverge between surface pairs, or break their payload contract on
//! arbitrary bytes.
//!
//! Every input drives the standalone sniffers and their 64 KiB parity pair,
//! both explicit transcript formats (`format="vtt"` and `format="srt"`), plus
//! the automatic `format=None` route when content sniffing resolves a
//! transcript. Never passing `format=None` for non-transcript bytes
//! keeps hostile bytes away from `pdf_oxide`'s uncapped recursive parser; the
//! non-transcript check itself is pinned by the aggregated non-PDF target.
//!
//! Errors are the expected answer for malformed or unrecognized input; only
//! panics, stack overflows, non-determinism, unbounded output, and contract
//! violations are bugs. The tracked seeds (`fuzz/seeds/documents_vtt/`) cover
//! BOM variants, CR/LF line endings, a one-cue SRT, malformed timings, nested
//! voices/ruby, entities, NOTE/STYLE/REGION blocks, CP1252 bytes, YouTube
//! rolling markup, over-depth nesting, and an empty SRT whose fail-closed
//! outcome is also re-verified at startup.

#![no_main]

use std::io::Cursor;

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    Backend, ConvertOptions, StructureOptions, StructurePayload, document_structure, sniff,
    sniff_reader, to_markdown_with, to_text_with,
};

#[path = "vtt_invariants.rs"]
mod vtt_invariants;

/// Keep each fuzz iteration cheap; the unit/sweep suites own multi-MiB
/// adversarial inputs and resource ceilings.
const MAX_INPUT_BYTES: usize = 16 * 1024;

/// The two transcript wire formats every input is driven through explicitly.
const FORMATS: [&str; 2] = ["vtt", "srt"];

/// An empty SRT is not sniffable and must fail closed rather than producing an
/// empty successful transcript.
const EMPTY_SRT_SEED: &[u8] = include_bytes!("../seeds/documents_vtt/empty_srt");

fuzz_target!(init: {
    verify_committed_seeds();
    verify_empty_srt_seed();
}, |data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    fuzz_one(data);
});

fn fuzz_one(data: &[u8]) {
    let sniffed = sniff(data);
    assert_eq!(sniffed, sniff(data), "sniff must be deterministic");
    let mut reader = Cursor::new(data);
    let sniffed_reader = sniff_reader(&mut reader, data.len() as u64)
        .expect("in-memory Cursor sniff_reader must not fail");
    assert_eq!(
        sniffed, sniffed_reader,
        "sniff and sniff_reader must agree byte-for-byte"
    );

    for format in FORMATS {
        check_transcript_surfaces(data, Some(format), format);
    }
    if let Some(format) = sniffed
        && FORMATS.contains(&format)
    {
        check_transcript_surfaces(data, None, format);
    }
}

fn assert_no_nul(text: &str, label: &str) {
    assert!(
        !text.contains('\0'),
        "{label} leaked a NUL scalar: {text:?}"
    );
}

/// Drive conversion and structure for one route (`format_arg = Some("vtt")`,
/// `Some("srt")`, or `None` for content-sniffed auto routing) and assert every
/// mandatory invariant across repeated runs.
fn check_transcript_surfaces(data: &[u8], format_arg: Option<&str>, expected_format: &str) {
    let markdown = to_markdown_with(
        data.to_vec(),
        None,
        format_arg,
        Backend::Auto,
        None,
        ConvertOptions::default(),
    );
    let text = to_text_with(
        data.to_vec(),
        None,
        format_arg,
        Backend::Auto,
        None,
        ConvertOptions::default(),
    );
    match (&markdown, &text) {
        (Ok(markdown), Ok(text)) => {
            assert_eq!(markdown.format, expected_format);
            assert_eq!(text.format, expected_format);
            assert_no_nul(&markdown.output, "to_markdown output");
            assert_no_nul(&text.output, "to_text output");
            let markdown_again = to_markdown_with(
                data.to_vec(),
                None,
                format_arg,
                Backend::Auto,
                None,
                ConvertOptions::default(),
            )
            .expect("a transcript that converted once must convert again");
            let text_again = to_text_with(
                data.to_vec(),
                None,
                format_arg,
                Backend::Auto,
                None,
                ConvertOptions::default(),
            )
            .expect("a transcript that converted once must convert again");
            assert_eq!(
                markdown.output, markdown_again.output,
                "to_markdown must be deterministic for {expected_format}"
            );
            assert_eq!(
                text.output, text_again.output,
                "to_text must be deterministic for {expected_format}"
            );
        }
        (Ok(_), Err(err)) => {
            panic!("to_text refused a transcript to_markdown converted: {err}")
        }
        (Err(_), Ok(_)) => {
            panic!("to_markdown refused a transcript to_text converted")
        }
        (Err(_), Err(_)) => {}
    }

    let options = StructureOptions::default();
    let report = document_structure(data.to_vec(), None, format_arg, Backend::Auto, &options);
    assert_eq!(
        report.is_ok(),
        markdown.is_ok(),
        "document_structure and conversion disagreed on whether {expected_format} bytes parse"
    );
    if let Ok(report) = &report {
        assert_eq!(report.format, expected_format);
        let StructurePayload::Vtt(structure) = &report.payload else {
            panic!("an explicit {expected_format} format produced a non-Vtt payload");
        };
        vtt_invariants::assert_structure_contract(structure, expected_format);
        let again = document_structure(data.to_vec(), None, format_arg, Backend::Auto, &options)
            .expect("a transcript structure that parsed once must parse again");
        assert_eq!(
            report, &again,
            "document_structure must be deterministic for {expected_format}"
        );
    }
}

/// Verify the committed empty SRT seed's distinct fail-closed outcome through
/// both sniffers and the explicit SRT structure and conversion entries.
fn verify_empty_srt_seed() {
    assert_eq!(sniff(EMPTY_SRT_SEED), None);
    let mut reader = Cursor::new(EMPTY_SRT_SEED);
    assert_eq!(
        sniff_reader(&mut reader, 0).expect("empty SRT sniff_reader must not fail"),
        None
    );
    for result in [
        document_structure(
            EMPTY_SRT_SEED.to_vec(),
            None,
            Some("srt"),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .map(|report| report.format),
        to_markdown_with(
            EMPTY_SRT_SEED.to_vec(),
            None,
            Some("srt"),
            Backend::Auto,
            None,
            ConvertOptions::default(),
        )
        .map(|converted| converted.format),
        to_text_with(
            EMPTY_SRT_SEED.to_vec(),
            None,
            Some("srt"),
            Backend::Auto,
            None,
            ConvertOptions::default(),
        )
        .map(|converted| converted.format),
    ] {
        let error = result.expect_err("empty SRT must fail closed");
        assert_eq!(error.to_string(), "srt: no valid subtitle cues");
    }
    fuzz_one(EMPTY_SRT_SEED);
}

/// Verify once at fuzzer startup that every committed nonempty curated seed
/// still sniffs as its intended transcript dialect, parses into a nonempty
/// `VttStructure`, and satisfies the full surface contract.
fn verify_committed_seeds() {
    let seeds: [(&str, &[u8], &str); 15] = [
        (
            "utf8_bom_vtt",
            include_bytes!("../seeds/documents_vtt/utf8_bom_vtt"),
            "vtt",
        ),
        (
            "utf16le_bom_vtt",
            include_bytes!("../seeds/documents_vtt/utf16le_bom_vtt"),
            "vtt",
        ),
        (
            "utf16be_bom_vtt",
            include_bytes!("../seeds/documents_vtt/utf16be_bom_vtt"),
            "vtt",
        ),
        (
            "utf32le_bom_vtt",
            include_bytes!("../seeds/documents_vtt/utf32le_bom_vtt"),
            "vtt",
        ),
        (
            "utf32be_bom_vtt",
            include_bytes!("../seeds/documents_vtt/utf32be_bom_vtt"),
            "vtt",
        ),
        (
            "crlf_vtt",
            include_bytes!("../seeds/documents_vtt/crlf_vtt"),
            "vtt",
        ),
        (
            "cr_only_vtt",
            include_bytes!("../seeds/documents_vtt/cr_only_vtt"),
            "vtt",
        ),
        (
            "srt_one_cue",
            include_bytes!("../seeds/documents_vtt/srt_one_cue"),
            "srt",
        ),
        (
            "malformed_timings_vtt",
            include_bytes!("../seeds/documents_vtt/malformed_timings_vtt"),
            "vtt",
        ),
        (
            "nested_markup_vtt",
            include_bytes!("../seeds/documents_vtt/nested_markup_vtt"),
            "vtt",
        ),
        (
            "html_entities_vtt",
            include_bytes!("../seeds/documents_vtt/html_entities_vtt"),
            "vtt",
        ),
        (
            "note_style_region_vtt",
            include_bytes!("../seeds/documents_vtt/note_style_region_vtt"),
            "vtt",
        ),
        (
            "cp1252_srt",
            include_bytes!("../seeds/documents_vtt/cp1252_srt"),
            "srt",
        ),
        (
            "youtube_rolling_vtt",
            include_bytes!("../seeds/documents_vtt/youtube_rolling_vtt"),
            "vtt",
        ),
        (
            "deep_nesting_vtt",
            include_bytes!("../seeds/documents_vtt/deep_nesting_vtt"),
            "vtt",
        ),
    ];
    for (name, bytes, expected_format) in seeds {
        assert_eq!(
            sniff(bytes),
            Some(expected_format),
            "committed seed {name} did not sniff as {expected_format}"
        );
        let mut reader = Cursor::new(bytes);
        assert_eq!(
            sniff_reader(&mut reader, bytes.len() as u64)
                .unwrap_or_else(|err| panic!("committed seed {name} sniff_reader failed: {err}")),
            Some(expected_format),
            "committed seed {name} sniff_reader disagreed with sniff"
        );
        let report = document_structure(
            bytes.to_vec(),
            None,
            Some(expected_format),
            Backend::Auto,
            &StructureOptions::default(),
        )
        .unwrap_or_else(|err| panic!("committed seed {name} failed to parse: {err}"));
        assert_eq!(report.format, expected_format);
        let StructurePayload::Vtt(structure) = &report.payload else {
            panic!("committed seed {name} did not return a Vtt payload");
        };
        assert!(
            !structure.cues.is_empty(),
            "committed seed {name} must carry at least one cue"
        );
        vtt_invariants::assert_structure_contract(structure, expected_format);
        fuzz_one(bytes);
    }
}
