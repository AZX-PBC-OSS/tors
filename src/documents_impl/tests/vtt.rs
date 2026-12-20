//! Native WebVTT and SRT transcripts: sniffing, routing, structure
//! extraction under `StructureBudget`, markup dialects, and conversion.

use std::io::Cursor;

use super::budget::{MAX_UNREADABLE_PARTS, StructureBudget};
use super::*;
use crate::documents_impl::vtt::{TranscriptDialect, structure_from_text};

fn vtt_structure(input: &[u8]) -> VttStructure {
    let report = document_structure(
        input.to_vec(),
        None,
        None,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .expect("transcript structure");
    assert_eq!(report.format, "vtt");
    match report.payload {
        StructurePayload::Vtt(structure) => structure,
        other => panic!("expected Vtt payload, got {other:?}"),
    }
}

fn vtt_structure_with_text(text: &str, budget: StructureBudget) -> VttStructure {
    structure_from_text(text, TranscriptDialect::Vtt, Some(budget)).expect("vtt structure")
}

fn srt_structure_with_text(text: &str, budget: StructureBudget) -> VttStructure {
    structure_from_text(text, TranscriptDialect::Srt, Some(budget)).expect("srt structure")
}

// --- sniffing ---------------------------------------------------------

#[test]
fn vtt_signature_accepts_exact_w3c_seventh_bytes_and_rejects_lookalikes() {
    for accepted in [
        &b"WEBVTT"[..],
        b"WEBVTT\n",
        b"WEBVTT\r",
        b"WEBVTT\r\n",
        b"WEBVTT ",
        b"WEBVTT\t",
        b"WEBVTT\n\n",
    ] {
        assert_eq!(sniff(accepted), Some("vtt"), "{accepted:?}");
    }
    for rejected in [
        &b"WEBVTT\0"[..],
        b"WEBVTT2\n",
        b"WEBVTT_foo\n",
        b"webvtt\n",
        b" WEBVTT\n",
    ] {
        assert_eq!(sniff(rejected), None, "{rejected:?}");
    }
    // A later NUL after a legal 7th byte does not veto VTT sniffing.
    assert_eq!(sniff(b"WEBVTT\ncue\0text\n"), Some("vtt"));
}

#[test]
fn vtt_sniffing_handles_boms_in_four_byte_before_two_byte_order() {
    let utf32le = [
        0xFF, 0xFE, 0x00, 0x00, b'W', 0, 0, 0, b'E', 0, 0, 0, b'B', 0, 0, 0, b'V', 0, 0, 0, b'T',
        0, 0, 0, b'T', 0, 0, 0, b'\n', 0, 0, 0,
    ];
    let utf32be = [
        0x00, 0x00, 0xFE, 0xFF, 0, 0, 0, b'W', 0, 0, 0, b'E', 0, 0, 0, b'B', 0, 0, 0, b'V', 0, 0,
        0, b'T', 0, 0, 0, b'T', 0, 0, 0, b'\n',
    ];
    let utf16le = [
        0xFF, 0xFE, b'W', 0, b'E', 0, b'B', 0, b'V', 0, b'T', 0, b'T', 0, b'\n', 0,
    ];
    let utf16be = [
        0xFE, 0xFF, 0, b'W', 0, b'E', 0, b'B', 0, b'V', 0, b'T', 0, b'T', 0, b'\n',
    ];
    assert_eq!(sniff(&utf32le), Some("vtt"));
    assert_eq!(sniff(&utf32be), Some("vtt"));
    assert_eq!(sniff(&utf16le), Some("vtt"));
    assert_eq!(sniff(&utf16be), Some("vtt"));
    assert_eq!(sniff(b"\xEF\xBB\xBFWEBVTT\n"), Some("vtt"));
}

#[test]
fn srt_sniffing_requires_one_complete_anchored_cue_and_block2_is_not_prose() {
    let cue = b"1\r\n00:00:01,000 --> 00:00:02,000\r\nHello\r\n";
    assert_eq!(sniff(cue), Some("srt"));
    // true EOF completes cue 1
    assert_eq!(
        sniff(b"1\n00:00:01,000 --> 00:00:02,000\nHello"),
        Some("srt")
    );
    // leading blank lines are skipped
    assert_eq!(
        sniff(b"\n \t\n1\n00:00:01,000 --> 00:00:02,000\nHi\n"),
        Some("srt")
    );
    // trailing settings are ignored
    assert_eq!(
        sniff(b"1\n00:00:01,000 --> 00:00:02,000 align:start\nHi\n"),
        Some("srt")
    );
    // Block 2 prose rejects the whole file
    assert_eq!(
        sniff(b"1\n00:00:01,000 --> 00:00:02,000\nHi\n\nJust some prose here\n"),
        None
    );
    // Block 2 compatible cue witness is accepted
    assert_eq!(
        sniff(b"1\n00:00:01,000 --> 00:00:02,000\nHi\n\n2\n00:00:03,000 --> 00:00:04,000\nThere\n"),
        Some("srt")
    );
    // Block 2 timing-only (numberless) witness is accepted
    assert_eq!(
        sniff(b"1\n00:00:01,000 --> 00:00:02,000\nHi\n\n00:00:03,000 --> 00:00:04,000\nThere\n"),
        Some("srt")
    );
    // malformed timing, dot-ms, negative times, and non-canonical shapes reject
    for rejected in [
        &b"one, two\nthree, four\n"[..],
        b"1. item\n2. item\n",
        b"1\n00:00:01.000 --> 00:00:02.000\nHi\n",
        b"1\n0:00:01,000 --> 00:00:02,000\nHi\n",
        b"1\n00:60:01,000 --> 00:00:02,000\nHi\n",
        b"1\n00:00:01,000 -> 00:00:02,000\nHi\n",
        b"1\n00:00:01,000 --> 00:00:02,000\n",
        b"Hello\n00:00:01,000 --> 00:00:02,000\nHi\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\0\n",
        b"1\n00:00:01,000 --> 00:00:02,000\nHi\x01\n",
    ] {
        assert_ne!(sniff(rejected), Some("srt"), "{rejected:?}");
    }
    // HTML and CSV precedence still hold
    assert_eq!(sniff(b"<!doctype html>\n<html></html>"), Some("html"));
    assert_eq!(sniff(b"unit,status\nT-101,healthy\n"), Some("csv"));
}

#[test]
fn srt_sniffing_accepts_utf16_bom_and_legacy_byte_payloads() {
    let text = "1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    let mut utf16le = vec![0xFF, 0xFE];
    for unit in text.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
    }
    assert_eq!(sniff(&utf16le), Some("srt"));
    // CP1252 curly quote/em dash payload bytes need no UTF-8 validity.
    assert_eq!(
        sniff(b"1\n00:00:01,000 --> 00:00:02,000\nIt\x92s caf\xe9\n"),
        Some("srt")
    );
}

#[test]
fn sniff_and_sniff_reader_agree_across_the_64k_boundary() {
    let cue_head = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    let mut vtt = b"WEBVTT\n\n".to_vec();
    vtt.extend_from_slice(cue_head);
    let mut srt = cue_head.to_vec();
    srt.extend(std::iter::repeat_n(b'x', SNIFF_PREFIX_BYTES + 32));

    for bytes in [vtt, srt] {
        for len in [
            bytes.len(),
            bytes.len().saturating_sub(1),
            SNIFF_PREFIX_BYTES.saturating_sub(1).min(bytes.len()),
            SNIFF_PREFIX_BYTES.min(bytes.len()),
            (SNIFF_PREFIX_BYTES + 1).min(bytes.len()),
        ] {
            let slice = &bytes[..len];
            let mut cursor = Cursor::new(slice);
            let via_reader = sniff_reader(&mut cursor, len as u64).unwrap();
            assert_eq!(via_reader, sniff(slice), "len={len}");
        }
    }
}

#[test]
fn srt_block1_truncated_inside_cue_is_rejected_while_complete_cue_survives() {
    let mut cue = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n".to_vec();
    cue.resize(SNIFF_PREFIX_BYTES + 10, b'a');
    let trimmed = &cue[..SNIFF_PREFIX_BYTES];
    // Cue 1 has no terminating blank line inside the prefix: reject.
    let mut reader = Cursor::new(trimmed);
    assert_eq!(sniff_reader(&mut reader, cue.len() as u64).unwrap(), None);
    assert_eq!(sniff(&cue), None);

    // Cue 1 terminates inside the prefix; Block 2 starts a compatible cue
    // whose timing line is complete and continues in trailing settings past
    // the prefix boundary.
    let mut with_block2 = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n\n2\n\
00:00:03,000 --> 00:00:04,000"
        .to_vec();
    with_block2.resize(SNIFF_PREFIX_BYTES + 10, b' ');
    let prefix = &with_block2[..SNIFF_PREFIX_BYTES];
    let mut reader = Cursor::new(prefix);
    assert_eq!(
        sniff_reader(&mut reader, with_block2.len() as u64).unwrap(),
        Some("srt")
    );

    // A Block-2 timing line cleanly truncated mid-prefix is still a valid
    // prefix of a compatible cue witness.
    let mut prefix_input = b"1\n00:00:01,000 --> 00:00:02,000\n".to_vec();
    let block2 = b"\n\n2\n00:00:03,000 --> 00:00:0";
    let filler_len = SNIFF_PREFIX_BYTES - prefix_input.len() - block2.len();
    prefix_input.extend(std::iter::repeat_n(b'x', filler_len));
    prefix_input.extend_from_slice(block2);
    prefix_input.extend_from_slice(b"00\nrest\n");
    assert_eq!(prefix_input.len(), SNIFF_PREFIX_BYTES + 8);
    let prefix = &prefix_input[..SNIFF_PREFIX_BYTES];
    let mut reader = Cursor::new(prefix);
    assert_eq!(
        sniff_reader(&mut reader, prefix_input.len() as u64).unwrap(),
        Some("srt")
    );
}

#[test]
fn srt_sniffing_does_not_treat_a_truncated_whitespace_line_as_a_blank_boundary() {
    let head = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    let mut input = head.to_vec();
    input.extend(std::iter::repeat_n(
        b'x',
        SNIFF_PREFIX_BYTES - head.len() - 2,
    ));
    input.extend_from_slice(b"\n not a blank line\n");

    assert_eq!(input[SNIFF_PREFIX_BYTES - 1], b' ');
    assert_eq!(sniff(&input[..SNIFF_PREFIX_BYTES]), Some("srt"));
    assert_eq!(sniff(&input), None);
    let mut reader = Cursor::new(&input[..SNIFF_PREFIX_BYTES]);
    assert_eq!(sniff_reader(&mut reader, input.len() as u64).unwrap(), None);
}

#[test]
fn transcript_sniffing_beats_offset_pdf_marker_while_preserving_pdf_controls() {
    let vtt_cases: &[&[u8]] = &[
        b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nSee %PDF-1.7 header\n",
        b"\xEF\xBB\xBFWEBVTT\n\n00:00:01.000 --> 00:00:02.000\nSee %PDF- header\n",
    ];
    for bytes in vtt_cases {
        assert_eq!(sniff(bytes), Some("vtt"), "{bytes:?}");
        let mut reader = Cursor::new(*bytes);
        assert_eq!(
            sniff_reader(&mut reader, bytes.len() as u64).unwrap(),
            Some("vtt"),
            "{bytes:?}"
        );
        let converted = to_markdown(
            bytes.to_vec(),
            Some("lecture.vtt"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "vtt");
        assert!(converted.output.contains("%PDF-"));
    }

    let srt_cases: &[&[u8]] = &[
        b"1\n00:00:01,000 --> 00:00:02,000\nSee %PDF-1.7 header\n",
        b"\xEF\xBB\xBF1\r\n00:00:01,000 --> 00:00:02,000\r\nSee %PDF- header\r\n",
    ];
    for bytes in srt_cases {
        assert_eq!(sniff(bytes), Some("srt"), "{bytes:?}");
        let mut reader = Cursor::new(*bytes);
        assert_eq!(
            sniff_reader(&mut reader, bytes.len() as u64).unwrap(),
            Some("srt"),
            "{bytes:?}"
        );
        let converted = to_text(
            bytes.to_vec(),
            Some("lecture.srt"),
            None,
            Backend::Auto,
            None,
        )
        .unwrap();
        assert_eq!(converted.format, "srt");
        assert!(converted.output.contains("%PDF-"));
    }

    // Negative controls: exact byte-0 %PDF- and preamble-prefixed %PDF-
    // within the first 1 KiB (without a valid transcript prefix) still sniff
    // as PDF on both byte-slice and seekable-reader paths.
    let pdf_controls: &[&[u8]] = &[
        b"%PDF-1.7\n%binary\n",
        b"%PDF-1.7\nWEBVTT\n\n00:00:01.000 --> 00:00:02.000\nhi\n",
        b"preamble bytes before header\n%PDF-1.7\n",
        b"WEBVTT2\n%PDF-1.7\n",
        b"1\nnot-a-timestamp\n%PDF-1.7\n",
    ];
    for bytes in pdf_controls {
        assert_eq!(sniff(bytes), Some("pdf"), "{bytes:?}");
        let mut reader = Cursor::new(*bytes);
        assert_eq!(
            sniff_reader(&mut reader, bytes.len() as u64).unwrap(),
            Some("pdf"),
            "{bytes:?}"
        );
    }

    // Exact byte-0 RTF containing %PDF- remains RTF on both paths.
    let rtf_control = b"{\\rtf1\\ansi See %PDF-1.7 header}";
    assert_eq!(sniff(rtf_control), Some("rtf"));
    let mut reader = Cursor::new(rtf_control.as_slice());
    assert_eq!(
        sniff_reader(&mut reader, rtf_control.len() as u64).unwrap(),
        Some("rtf")
    );
}

// --- routing, format authority, geometry, capabilities ---------------

#[test]
fn transcript_names_and_routing_resolve_wire_true_formats() {
    for (name, kind) in [
        ("vtt", Kind::Vtt),
        ("VTT", Kind::Vtt),
        (".vtt", Kind::Vtt),
        ("webvtt", Kind::Vtt),
        ("WebVTT", Kind::Vtt),
        ("srt", Kind::Srt),
        ("SRT", Kind::Srt),
        (".srt", Kind::Srt),
    ] {
        assert_eq!(Kind::from_name(name), Some(kind), "{name:?}");
    }
    for backend in [Backend::Oxide, Backend::Anydoc] {
        for kind in [Kind::Vtt, Kind::Srt] {
            assert!(matches!(
                engine_for(kind, backend),
                Err(DocumentError::UnsupportedBackend { format, .. }) if format == kind.name()
            ));
        }
    }
    for (kind, dialect) in [
        (Kind::Vtt, TranscriptDialect::Vtt),
        (Kind::Srt, TranscriptDialect::Srt),
    ] {
        assert_eq!(
            engine_for(kind, Backend::Auto).ok(),
            Some(Engine::Vtt(dialect))
        );
        assert_eq!(geometry_engine(kind, Backend::Auto, b"").ok(), Some(None));
        assert_eq!(geometry_engine(kind, Backend::Oxide, b"").ok(), Some(None));
        assert_eq!(geometry_engine(kind, Backend::Anydoc, b"").ok(), Some(None));
        assert!(is_no_geometry_format(kind.name()));
    }
}

#[test]
fn transcript_conversion_is_native_and_honours_explicit_format_authority() {
    let vtt = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello\n";
    let srt = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n";

    let vtt_md = to_markdown(vtt.to_vec(), None, None, Backend::Auto, None).unwrap();
    assert_eq!(vtt_md.format, "vtt");
    assert_eq!(vtt_md.output, "Hello");
    let srt_text = to_text(srt.to_vec(), None, None, Backend::Auto, None).unwrap();
    assert_eq!(srt_text.format, "srt");
    assert_eq!(srt_text.output, "Hello");

    for (bytes, format) in [(vtt.as_slice(), "srt"), (srt.as_slice(), "vtt")] {
        let err = to_markdown(bytes.to_vec(), None, Some(format), Backend::Auto, None).unwrap_err();
        assert!(matches!(err, DocumentError::Convert(_)), "{err:?}");
    }
    // Explicit format="vtt" on SRT bytes fails the signature gate.
    assert!(matches!(
        to_markdown(srt.to_vec(), None, Some("vtt"), Backend::Auto, None),
        Err(DocumentError::Convert(_))
    ));
    // Explicit format="srt" rejects a valid WebVTT signature.
    assert!(matches!(
        to_markdown(vtt.to_vec(), None, Some("srt"), Backend::Auto, None),
        Err(DocumentError::Convert(_))
    ));
    // Empty/cue-less SRT fails closed; valid zero-cue VTT succeeds empty.
    assert!(matches!(
        to_markdown(Vec::new(), None, Some("srt"), Backend::Auto, None),
        Err(DocumentError::Convert(_))
    ));
    assert!(matches!(
        to_markdown(
            b"1\nnot a timing line\n".to_vec(),
            None,
            Some("srt"),
            Backend::Auto,
            None
        ),
        Err(DocumentError::Convert(_))
    ));
    let zero = to_markdown(b"WEBVTT\n".to_vec(), None, Some("vtt"), Backend::Auto, None).unwrap();
    assert_eq!(zero.output, "");
    let zero_text = to_text(b"WEBVTT\n".to_vec(), None, Some("vtt"), Backend::Auto, None).unwrap();
    assert_eq!(zero_text.output, "");
    // Numberless SRT parses with explicit format.
    let numberless = to_markdown(
        b"00:00:01,000 --> 00:00:02,000\nNumberless\n".to_vec(),
        None,
        Some("srt"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(numberless.output, "Numberless");
}

#[test]
fn transcript_backends_and_cross_argument_guards_refuse_honestly() {
    let vtt = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello\n".to_vec();
    for backend in [Backend::Oxide, Backend::Anydoc] {
        for err in [
            to_markdown(vtt.clone(), None, None, backend, None).unwrap_err(),
            document_structure(
                vtt.clone(),
                None,
                None,
                backend,
                &StructureOptions::default(),
            )
            .unwrap_err(),
        ] {
            assert!(matches!(err, DocumentError::UnsupportedBackend { .. }));
            assert!(err.to_string().contains("use backend='auto'"));
        }
        // Capability resolution precedes zero max_bytes.
        let err = to_markdown_with(
            vtt.clone(),
            None,
            None,
            backend,
            None,
            ConvertOptions {
                max_bytes: Some(0),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(matches!(err, DocumentError::UnsupportedBackend { .. }));
    }
    assert!(matches!(
        to_markdown(vtt.clone(), None, None, Backend::Auto, Some(vec![0])),
        Err(DocumentError::Pages(_))
    ));
    assert!(matches!(
        to_markdown_with(
            vtt.clone(),
            None,
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                password: Some("pw"),
                ..Default::default()
            }
        ),
        Err(DocumentError::Convert(_))
    ));
    let exclude = vec!["nav".to_string()];
    assert!(matches!(
        to_markdown_with(
            vtt.clone(),
            None,
            None,
            Backend::Auto,
            None,
            ConvertOptions {
                exclude_tags: Some(&exclude),
                ..Default::default()
            }
        ),
        Err(DocumentError::ExcludeTags(_))
    ));
    assert!(matches!(
        document_structure(
            vtt.clone(),
            None,
            None,
            Backend::Auto,
            &StructureOptions::default().with_max_cell_chars(8)
        ),
        Err(DocumentError::Convert(_))
    ));
    // Geometry surfaces answer the single-flow [None] row.
    assert_eq!(
        page_geometry(
            vtt.clone(),
            None,
            None,
            Backend::Auto,
            &ConvertOptions::default()
        )
        .unwrap(),
        vec![None]
    );
    assert!(!has_macros(&vtt).unwrap());
}

#[test]
fn transcript_input_ceilings_enforce_max_bytes_and_use_the_dedicated_vtt_message() {
    let vtt = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello world\n".to_vec();
    let err = to_markdown_with(
        vtt.clone(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
        ConvertOptions {
            max_bytes: Some(8),
            ..Default::default()
        },
    )
    .unwrap_err();
    let message = err.to_string();
    assert!(
        message.contains("vtt engine lane's input ceiling")
            && message.contains("decoded text")
            && message.contains("buffered cues")
            && message.contains("rendered output"),
        "{message}"
    );
    assert!(
        !message.contains("office_oxide") && !message.contains("146x"),
        "{message}"
    );
    let err = document_structure(
        vtt.clone(),
        None,
        Some("vtt"),
        Backend::Auto,
        &StructureOptions::default().with_max_bytes(8),
    )
    .unwrap_err();
    assert!(err.to_string().contains("vtt engine lane's input ceiling"));
    let err = to_markdown_with(
        vtt.clone(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
        ConvertOptions {
            max_bytes: Some(0),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert_eq!(err.to_string(), "max_bytes must be positive");

    let exact = to_markdown_with(
        vtt.clone(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
        ConvertOptions {
            max_bytes: Some(vtt.len()),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(exact.output, "Hello world");
    let exact_structure = document_structure(
        vtt.clone(),
        None,
        Some("vtt"),
        Backend::Auto,
        &StructureOptions::default().with_max_bytes(vtt.len()),
    )
    .unwrap();
    let StructurePayload::Vtt(structure) = exact_structure.payload else {
        panic!("expected Vtt payload");
    };
    assert_eq!(structure.cues[0].text, "Hello world");
}

#[test]
fn transcript_provisional_read_ceiling_is_metered_before_parsing() {
    let vtt = b"WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello\n";
    let srt = b"1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    let numberless_srt = b"00:00:01,000 --> 00:00:02,000\nHello\n";
    assert_eq!(sniff(numberless_srt), None);
    for (bytes, name_hint, format) in [
        (vtt.as_slice(), None, None),
        (srt.as_slice(), None, None),
        (numberless_srt, Some("meeting.srt"), None),
        (b"", None, Some("vtt")),
        (b"", None, Some("srt")),
    ] {
        assert_eq!(
            provisional_read_ceiling(bytes, name_hint, format, Backend::Auto, usize::MAX),
            DEFAULT_ANYDOC_INPUT_LIMIT,
            "name_hint={name_hint:?}, format={format:?}"
        );
    }
}

// --- WebVTT structure semantics ---------------------------------------

#[test]
fn vtt_wpt_timing_negative_and_garbage_anchors_hold() {
    let input = "WEBVTT\n\n\
00:00:00.000 --> 00:00:00.000\nzero\n\n\
00:01:00.000 --> 00:00:30.000\ninverted\n\n\
00:00:30.000 --> 00:00:40.000\nlater\n\n\
00:00:20.000 --> 00:00:25.000\nnonmonotonic\n";
    let structure = vtt_structure(input.as_bytes());
    assert_eq!(structure.cues.len(), 4);
    assert_eq!(structure.cues[0].start_ms, 0);
    assert_eq!(structure.cues[0].end_ms, 0);
    assert_eq!(structure.cues[1].start_ms, 60_000);
    assert_eq!(structure.cues[1].end_ms, 30_000);
    assert_eq!(structure.cues[2].start_ms, 30_000);
    assert_eq!(structure.cues[3].start_ms, 20_000);
    assert!(structure.unreadable_parts.is_empty());
    for (idx, cue) in structure.cues.iter().enumerate() {
        assert_eq!(cue.index, idx);
    }

    let garbage = "WEBVTT\n\n\
-00:00:01.000 --> 00:00:02.000\nnegative\n\n\
00:00:01.000 -> 00:00:02.000\nbad arrow\n\n\
00:00:01.000 --> 00:00:02.00\nshort ms\n\n\
00:00:01.000 --> 00:00:02.000\nvalid\n";
    let structure = vtt_structure(garbage.as_bytes());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "valid");
    assert_eq!(structure.unreadable_parts.len(), 3);
    assert!(
        structure
            .unreadable_parts
            .iter()
            .all(|part| part.starts_with("line ") && part.contains(": "))
    );
    // ALL malformed timings still succeed as zero-cue VTT.
    let all_bad = structure_from_text(
        "WEBVTT\n\n00:00:01.000 --> nope\nx\n",
        TranscriptDialect::Vtt,
        Some(StructureBudget::new()),
    )
    .unwrap();
    assert!(all_bad.cues.is_empty());
    assert_eq!(all_bad.unreadable_parts.len(), 1);

    // A malformed timing line cannot double as a cue identifier for the next
    // timing line in the same block.
    let malformed_then_valid = "WEBVTT\n\n\
-00:00:01.000 --> 00:00:02.000\n\
00:00:03.000 --> 00:00:04.000\ntext\n";
    let structure = vtt_structure(malformed_then_valid.as_bytes());
    assert!(structure.cues.is_empty());
    assert_eq!(structure.unreadable_parts.len(), 1);
}

#[test]
fn vtt_timestamps_support_long_hours_and_recover_from_u64_overflow() {
    let long = "WEBVTT\n\n100:00:01.500 --> 00100:00:02.000\nlong\n\n\
999999999999999999999999:00:00.000 --> 00:00:01.000\noverflow\n";
    let structure = vtt_structure(long.as_bytes());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].start_ms, 100 * 3_600_000 + 1_500);
    assert_eq!(structure.cues[0].end_ms, 100 * 3_600_000 + 2_000);
    assert_eq!(structure.unreadable_parts.len(), 1);
}

#[test]
fn vtt_minute_second_timestamps_parse_and_validate_ranges() {
    let input = "WEBVTT\n\n\
00:01.500 --> 01:02.250\nshort\n\n\
00:60.000 --> 01:00.000\nbad seconds\n\n\
60:00.000 --> 60:01.000\nbad minutes\n";
    let structure = vtt_structure(input.as_bytes());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "short");
    assert_eq!(structure.cues[0].start_ms, 1_500);
    assert_eq!(structure.cues[0].end_ms, 62_250);
    assert_eq!(structure.unreadable_parts.len(), 2);
}

#[test]
fn srt_explicit_format_requires_canonical_comma_timestamps() {
    let valid = "1\n100:00:01,500 --> 00100:00:02,000\nlong\n";
    let structure = srt_structure_with_text(valid, StructureBudget::new());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].start_ms, 100 * 3_600_000 + 1_500);
    assert_eq!(structure.cues[0].end_ms, 100 * 3_600_000 + 2_000);

    for invalid in [
        "1\n00:00:01.000 --> 00:00:02.000\ndot milliseconds\n",
        "1\n00:01,000 --> 00:02,000\nshort form\n",
        "1\n00:60:01,000 --> 00:00:02,000\nbad seconds\n",
    ] {
        assert!(matches!(
            structure_from_text(
                invalid,
                TranscriptDialect::Srt,
                Some(StructureBudget::new())
            ),
            Err(DocumentError::Convert(_))
        ));
    }
}

#[test]
fn vtt_header_notes_styles_regions_and_cue_ids_extract_cleanly() {
    let input = "WEBVTT Kind: captions\nLanguage: en-US\n\
\n\
STYLE\n::cue { color: red }\n\n\
REGION\nid:top\n\n\
NOTE\n## Summary\nLine two\n\n\
NOTE inline comment\n\n\
cue-id-1\n00:00:01.000 --> 00:00:02.000 align:start line:90%\n<v Speaker Name>Hello &amp; welcome</v>\n\n\
00:00:03.000 --> 00:00:04.000\nSecond\n";
    let structure = vtt_structure(input.as_bytes());
    assert_eq!(
        structure.header.as_deref(),
        Some("Kind: captions\nLanguage: en-US")
    );
    assert_eq!(
        structure.notes,
        vec!["## Summary\nLine two", "inline comment"]
    );
    assert!(structure.unreadable_parts.is_empty());
    assert_eq!(structure.cues.len(), 2);
    assert_eq!(structure.cues[0].cue_id.as_deref(), Some("cue-id-1"));
    assert_eq!(structure.cues[0].speakers, vec!["Speaker Name"]);
    assert_eq!(structure.cues[0].speaker(), Some("Speaker Name"));
    assert_eq!(structure.cues[0].text, "Hello & welcome");
    assert_eq!(structure.cues[1].cue_id, None);
    assert_eq!(structure.cues[1].speaker(), None);
}

#[test]
fn vtt_timing_lines_terminate_blocks_without_blank_separators() {
    // Signature followed immediately by a cue timing line (no blank line).
    let direct = b"WEBVTT\n00:00:01.000 --> 00:00:02.000\n<v Alice>Hello\n";
    let structure = vtt_structure(direct);
    assert_eq!(structure.header, None);
    assert!(structure.unreadable_parts.is_empty());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].start_ms, 1_000);
    assert_eq!(structure.cues[0].end_ms, 2_000);
    assert_eq!(structure.cues[0].speakers, vec!["Alice"]);
    assert_eq!(structure.cues[0].text, "Hello");

    let md = to_markdown_with(
        direct.to_vec(),
        None,
        None,
        Backend::Auto,
        None,
        ConvertOptions::default(),
    )
    .expect("vtt markdown");
    assert_eq!(md.format, "vtt");
    assert_eq!(md.output, "**Alice:** Hello");
    let plain = to_text_with(
        direct.to_vec(),
        None,
        None,
        Backend::Auto,
        None,
        ConvertOptions::default(),
    )
    .expect("vtt text");
    assert_eq!(plain.format, "vtt");
    assert_eq!(plain.output, "Alice: Hello");

    // Header metadata followed directly by a timing line without a blank line.
    let with_meta = b"WEBVTT\nKind: captions\n00:00:01.000 --> 00:00:02.000\nHi\n";
    let structure = vtt_structure(with_meta);
    assert_eq!(structure.header.as_deref(), Some("Kind: captions"));
    assert!(structure.unreadable_parts.is_empty());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "Hi");
    let md = to_markdown_with(
        with_meta.to_vec(),
        None,
        None,
        Backend::Auto,
        None,
        ConvertOptions::default(),
    )
    .expect("vtt markdown with header");
    assert_eq!(md.output, "Hi");

    // NOTE, STYLE, REGION, and consecutive cues terminated directly by `-->`.
    let packed = b"WEBVTT Title\n\
00:00:01.000 --> 00:00:02.000\nFirst\n\
00:00:03.000 --> 00:00:04.000\nSecond\n\n\
NOTE summary\n\
00:00:05.000 --> 00:00:06.000\nAfter note\n\n\
STYLE\n::cue { color: red }\n\
00:00:07.000 --> 00:00:08.000\nAfter style\n\n\
REGION\nid:top\n\
00:00:09.000 --> 00:00:10.000\nAfter region\n";
    let structure = vtt_structure(packed);
    assert_eq!(structure.header.as_deref(), Some("Title"));
    assert_eq!(structure.notes, vec!["summary"]);
    assert!(structure.unreadable_parts.is_empty());
    let texts: Vec<&str> = structure.cues.iter().map(|c| c.text.as_str()).collect();
    assert_eq!(
        texts,
        vec![
            "First",
            "Second",
            "After note",
            "After style",
            "After region"
        ]
    );
    let plain = to_text_with(
        packed.to_vec(),
        None,
        None,
        Backend::Auto,
        None,
        ConvertOptions::default(),
    )
    .expect("packed vtt text");
    assert_eq!(
        plain.output,
        "First\n\nSecond\n\nAfter note\n\nAfter style\n\nAfter region"
    );
}

#[test]
fn vtt_tags_entities_and_bare_angle_brackets_follow_w3c_rules() {
    let cases = [
        ("<rt>outside</rt>", "outside"),
        ("<ruby>base<rt>annotation</rt></ruby>", "base"),
        ("a < b", "a "),
        ("x<5", "x"),
        ("<V Alice>text</V>", "text"),
        ("&lt;b&gt;", "<b>"),
        ("&amp;amp;", "&amp;"),
        ("&am<i></i>p;", "&amp;"),
        ("<00:01:02.345><c>word</c>", "word"),
        ("line one\nline two", "line one\nline two"),
        ("<br>kept", "kept"),
    ];
    for (cue_text, expected) in cases {
        let input = format!("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n{cue_text}\n");
        let structure = vtt_structure(input.as_bytes());
        assert_eq!(structure.cues.len(), 1, "{cue_text:?}");
        assert_eq!(structure.cues[0].text, expected, "{cue_text:?}");
        if cue_text.contains("<V") {
            assert!(structure.cues[0].speakers.is_empty());
        }
    }
    let entities = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n\
&nbsp;&lrm;&rlm;&#65;&#x42;<v R&amp;D Team>ok</v>\n";
    let structure = vtt_structure(entities.as_bytes());
    assert_eq!(structure.cues[0].speakers, vec!["R&D Team"]);
    assert!(structure.cues[0].text.starts_with('\u{00A0}'));
    assert!(structure.cues[0].text.contains("\u{200E}\u{200F}ABok"));
}

#[test]
fn vtt_speakers_deduplicate_and_mixed_voices_are_unlabelled() {
    let input = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n\
<v Alice>one <v Bob>two <v Alice>three</v></v></v>\n\n\
00:00:03.000 --> 00:00:04.000\n<v.class1.class2 Single>only\n";
    let structure = vtt_structure(input.as_bytes());
    assert_eq!(structure.cues[0].speakers, vec!["Alice", "Bob"]);
    assert_eq!(structure.cues[0].speaker(), None);
    assert_eq!(structure.cues[0].text, "one two three");
    assert_eq!(structure.cues[1].speakers, vec!["Single"]);
    assert_eq!(structure.cues[1].speaker(), Some("Single"));

    let mixed = to_markdown(
        input.as_bytes().to_vec(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(mixed.output, "one two three\n\n**Single:** only");
    let text = to_text(
        input.as_bytes().to_vec(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(text.output, "one two three\n\nSingle: only");
}

#[test]
fn vtt_mismatched_end_tags_follow_current_node_rules() {
    let input = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n\
<ruby>base<rt>hidden</ruby>still\n\n\
00:00:03.000 --> 00:00:04.000\n<v Alice>hi</b>there</v>\n";
    let structure = vtt_structure(input.as_bytes());
    assert_eq!(structure.cues.len(), 2, "{structure:?}");
    // W3C §6.4's special Ruby rule pops both the Ruby Text Object and its
    // parent Ruby Object, so `still` is ordinary cue text again.
    assert_eq!(structure.cues[0].text, "basestill");
    assert_eq!(structure.cues[1].text, "hithere");
    assert_eq!(structure.cues[1].speaker(), Some("Alice"));
}

#[test]
fn vtt_end_tag_names_include_whitespace() {
    let input = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n\
<ruby>base<rt>hidden</rt ignored>still</rt>after</ruby>end\n";
    let structure = vtt_structure(input.as_bytes());
    assert_eq!(structure.cues.len(), 1, "{structure:?}");
    // The first apparent end tag is named `rt ignored`, not `rt`, so it
    // cannot close the Ruby Text Object. Only the exact `</rt>` ends it.
    assert_eq!(structure.cues[0].text, "baseafterend");
}

#[test]
fn transcript_conversion_does_not_apply_structure_budget_caps() {
    let huge_speaker = "S".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 100);
    let input = format!("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v {huge_speaker}>hi\n");
    let md = to_markdown(
        input.as_bytes().to_vec(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert!(md.output.contains(&huge_speaker));
}

#[test]
fn vtt_conversion_renders_cleanly_and_skips_empty_cues_and_metadata() {
    let input = "WEBVTT\n\nNOTE hidden\n\n\
00:00:01.000 --> 00:00:02.000\n<v Alice>Hello *world* _under_ \\slash</v>\n\n\
00:00:02.000 --> 00:00:03.000\n   \n\n\
00:00:03.000 --> 00:00:04.000\nPlain\n";
    let md = to_markdown(
        input.as_bytes().to_vec(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(
        md.output,
        "**Alice:** Hello *world* _under_ \\slash\n\nPlain"
    );
    let text = to_text(
        input.as_bytes().to_vec(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(text.output, "Alice: Hello *world* _under_ \\slash\n\nPlain");
    assert!(!text.output.contains("NOTE"));
}

#[test]
fn vtt_real_world_fixtures_preserve_expected_shapes() {
    // Microsoft Teams: <v Speaker Name> + UUID cue id.
    let teams = "WEBVTT\n\n\
a1b2c3d4-e5f6-7890-abcd-ef1234567890\n\
00:00:00.000 --> 00:00:04.000\n<v Jane Doe>Quarterly numbers are in.</v>\n";
    let structure = vtt_structure(teams.as_bytes());
    assert_eq!(
        structure.cues[0].cue_id.as_deref(),
        Some("a1b2c3d4-e5f6-7890-abcd-ef1234567890")
    );
    assert_eq!(structure.cues[0].speaker(), Some("Jane Doe"));

    // Zoom keeps Name: utterance verbatim and never infers speakers.
    let zoom = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nAlice Smith: hello everyone\n";
    let structure = vtt_structure(zoom.as_bytes());
    assert!(structure.cues[0].speakers.is_empty());
    assert_eq!(structure.cues[0].text, "Alice Smith: hello everyone");

    // YouTube: header metadata, inline timestamps, >> ALICE:, zero-duration.
    let youtube = "WEBVTT\nKind: captions\nLanguage: en-US\n\n\
00:00:01.000 --> 00:00:02.000\n<00:00:01.500><c>hello</c>\n\n\
00:00:02.000 --> 00:00:02.000\n>> ALICE: hi\n";
    let structure = vtt_structure(youtube.as_bytes());
    assert_eq!(
        structure.header.as_deref(),
        Some("Kind: captions\nLanguage: en-US")
    );
    assert_eq!(structure.cues[0].text, "hello");
    assert_eq!(structure.cues[1].text, ">> ALICE: hi");
    assert_eq!(structure.cues[1].start_ms, structure.cues[1].end_ms);

    // Fathom leading NOTE summary is preserved in notes, omitted from output.
    let fathom = "WEBVTT\n\nNOTE\n## Summary\nA short meeting\n\n\
00:00:01.000 --> 00:00:02.000\n<v Sam>Hi</v>\n";
    let structure = vtt_structure(fathom.as_bytes());
    assert_eq!(structure.notes, vec!["## Summary\nA short meeting"]);
    let md = to_markdown(
        fathom.as_bytes().to_vec(),
        None,
        Some("vtt"),
        Backend::Auto,
        None,
    )
    .unwrap();
    assert_eq!(md.output, "**Sam:** Hi");

    // Whisper nonmonotonic starts stay in document order with no diagnostic.
    let whisper = "WEBVTT\n\n\
00:00:05.000 --> 00:00:06.000\nlater\n\n\
00:00:02.000 --> 00:00:03.000\nearlier\n";
    let structure = vtt_structure(whisper.as_bytes());
    assert_eq!(structure.cues[0].start_ms, 5_000);
    assert_eq!(structure.cues[1].start_ms, 2_000);
    assert!(structure.unreadable_parts.is_empty());
}

#[test]
fn vtt_crlf_cr_nul_and_bom_variants_parse_identically() {
    let lf = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHello\n";
    let crlf = "WEBVTT\r\n\r\n00:00:01.000 --> 00:00:02.000\r\nHello\r\n";
    let cr = "WEBVTT\r\r00:00:01.000 --> 00:00:02.000\rHello\r";
    for input in [lf, crlf, cr] {
        let structure = vtt_structure(input.as_bytes());
        assert_eq!(structure.cues.len(), 1);
        assert_eq!(structure.cues[0].text, "Hello");
    }
    let with_nul = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\nHi\0there\n";
    let structure = vtt_structure(with_nul.as_bytes());
    assert_eq!(structure.cues[0].text, "Hi\u{FFFD}there");

    let utf16le = {
        let mut bytes = vec![0xFF, 0xFE];
        for unit in lf.encode_utf16() {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    };
    assert!(looks_like_vtt(&utf16le));
    let structure = vtt_structure(&utf16le);
    assert_eq!(structure.cues[0].text, "Hello");
}

// --- SRT structure semantics and tokenizer ----------------------------

#[test]
fn srt_structure_preserves_metadata_and_counter_rules() {
    let input = "001\n00:00:01,000 --> 00:00:02,000\nFirst\n\n\
5\n00:00:03,000 --> 00:00:04,000\nSecond\n\n\
00:00:05,000 --> 00:00:06,000\nNumberless\nsideways\n\n\
garbage block\n\n\
-00:00:01,000 --> 00:00:02,000\nbad\n";
    let structure = srt_structure_with_text(input, StructureBudget::new());
    assert_eq!(structure.header, None);
    assert!(structure.notes.is_empty());
    assert_eq!(structure.cues.len(), 3);
    assert_eq!(structure.cues[0].cue_id.as_deref(), Some("001"));
    assert_eq!(structure.cues[1].cue_id.as_deref(), Some("5"));
    assert_eq!(structure.cues[2].cue_id, None);
    assert_eq!(structure.cues[2].text, "Numberless\nsideways");
    assert!(structure.cues.iter().all(|cue| cue.speakers.is_empty()));
    assert_eq!(structure.unreadable_parts.len(), 2);
    assert!(
        structure
            .unreadable_parts
            .iter()
            .all(|part| part.starts_with("line "))
    );
}

#[test]
fn srt_nonnumeric_counter_lines_are_stray_blocks_not_cue_ids() {
    let malformed = "not-an-index\n00:00:01,000 --> 00:00:02,000\nwrong\n";
    assert!(matches!(
        structure_from_text(
            malformed,
            TranscriptDialect::Srt,
            Some(StructureBudget::new())
        ),
        Err(DocumentError::Convert(_))
    ));

    let recovered = format!("{malformed}\n1\n00:00:03,000 --> 00:00:04,000\nright\n");
    let structure = srt_structure_with_text(&recovered, StructureBudget::new());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "right");
    assert_eq!(structure.cues[0].cue_id.as_deref(), Some("1"));
    assert_eq!(structure.unreadable_parts.len(), 1);
    assert!(structure.unreadable_parts[0].starts_with("line 1: "));
}

#[test]
fn srt_tokenizer_strips_only_the_allowlist_br_and_same_line_ass() {
    let input = "1\n00:00:01,000 --> 00:00:02,000\n\
Fish &amp; Chips <b>bold</b> <i>it</i> <u>u</u> <s>s</s> <font color=\"red\">f</font>\n\
line<br>break<br />again<BR/>end\n\
{\\an8}Top {\\pos(100,200)}pos {\\b0}\n\
{\"k\": 1} <custom> <v Alice> a < b x<5\n\
</b> </bold>\n\
{\\an8 <b>bold</b>\n\
<b {\\an8}raw\n\
?a=1&reg=2 &#39; &quot;\n";
    let structure = srt_structure_with_text(input, StructureBudget::new());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(
        structure.cues[0].text,
        "Fish &amp; Chips bold it u s f\n\
line\nbreak\nagain\nend\n\
Top pos \n\
{\"k\": 1} <custom> <v Alice> a < b x<5\n\x20</bold>\n\
{\\an8 bold\n\
<b raw\n\
?a=1&reg=2 &#39; &quot;"
    );
    assert!(structure.cues[0].speakers.is_empty());
}

#[test]
fn srt_tokenizer_strips_self_closing_allowlisted_tags() {
    let input = "1\n00:00:01,000 --> 00:00:02,000\n\
<b/>A<i/>B<u/>C<s/>D<font/>E<custom/>F<b/ >G\n";
    let structure = srt_structure_with_text(input, StructureBudget::new());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "ABCDE<custom/>FG");
}

#[test]
fn srt_tokenizer_honours_quoted_attribute_delimiters() {
    let input = "1\n00:00:01,000 --> 00:00:02,000\n\
<font title=\"a > b\">Fish</font> <b title='x > y'>Bold</b> <custom title=\"x > y\">literal</custom>\n";
    let structure = srt_structure_with_text(input, StructureBudget::new());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(
        structure.cues[0].text,
        "Fish Bold <custom title=\"x > y\">literal</custom>"
    );
}

#[test]
fn srt_adversarial_unterminated_markers_complete_in_linear_time() {
    let mut text = String::from("1\n00:00:01,000 --> 00:00:02,000\n");
    text.push_str(&"<".repeat(50_000));
    text.push('\n');
    text.push_str(&"{\\".repeat(25_000));
    text.push('\n');
    let structure = srt_structure_with_text(&text, StructureBudget::new());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text.matches('<').count(), 50_000);
}

#[test]
fn srt_decoding_covers_cp1252_utf16_utf32_crlf_cr_and_nul() {
    let cp1252 = b"1\r\n00:00:01,000 --> 00:00:02,000\r\nIt\x92s caf\xe9 \x80\r\n";
    let structure = vtt_or_srt(cp1252, Some("srt"));
    assert_eq!(structure.cues[0].text, "It\u{2019}s caf\u{00E9} \u{20AC}");

    let base = "1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    let mut utf16le = vec![0xFF, 0xFE];
    let mut utf16be = vec![0xFE, 0xFF];
    for unit in base.encode_utf16() {
        utf16le.extend_from_slice(&unit.to_le_bytes());
        utf16be.extend_from_slice(&unit.to_be_bytes());
    }
    assert_eq!(vtt_or_srt(&utf16le, None).cues[0].text, "Hello");
    assert_eq!(vtt_or_srt(&utf16be, None).cues[0].text, "Hello");

    let mut utf32le = vec![0xFF, 0xFE, 0x00, 0x00];
    let mut utf32be = vec![0x00, 0x00, 0xFE, 0xFF];
    for ch in base.chars() {
        utf32le.extend_from_slice(&(ch as u32).to_le_bytes());
        utf32be.extend_from_slice(&(ch as u32).to_be_bytes());
    }
    assert_eq!(vtt_or_srt(&utf32le, None).cues[0].text, "Hello");
    assert_eq!(vtt_or_srt(&utf32be, None).cues[0].text, "Hello");

    let cr = b"1\r00:00:01,000 --> 00:00:02,000\rHello\r";
    assert_eq!(vtt_or_srt(cr, Some("srt")).cues[0].text, "Hello");
    let utf8_bom = b"\xEF\xBB\xBF1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    assert_eq!(sniff(utf8_bom), Some("srt"));
    assert_eq!(vtt_or_srt(utf8_bom, None).cues[0].text, "Hello");
    let nul = b"1\n00:00:01,000 --> 00:00:02,000\nHi\0there\n";
    assert_eq!(vtt_or_srt(nul, Some("srt")).cues[0].text, "Hi\u{FFFD}there");
}

fn vtt_or_srt(bytes: &[u8], format: Option<&str>) -> VttStructure {
    let report = document_structure(
        bytes.to_vec(),
        None,
        format,
        Backend::Auto,
        &StructureOptions::default(),
    )
    .expect("structure");
    assert_eq!(report.format, "srt");
    match report.payload {
        StructurePayload::Vtt(structure) => structure,
        other => panic!("expected Vtt payload, got {other:?}"),
    }
}

// --- budgets, depth, and resource bounds ------------------------------

#[test]
fn vtt_structure_budget_entry_and_text_caps_omit_whole_entries() {
    let text = "WEBVTT\n\n\
00:00:01.000 --> 00:00:02.000\none\n\n\
00:00:03.000 --> 00:00:04.000\nthree\n";
    let budget = vtt_structure_with_text(text, StructureBudget::with_ceilings(1, usize::MAX));
    assert_eq!(budget.cues.len(), 1);
    assert!(budget.entries_truncated);
    assert!(!budget.text_truncated);

    let text_capped = vtt_structure_with_text(text, StructureBudget::with_ceilings(usize::MAX, 2));
    assert!(text_capped.cues.is_empty());
    assert!(text_capped.entries_truncated);
    assert!(text_capped.text_truncated);

    // Exact boundary admits the first cue (3 bytes); the second (5 bytes)
    // would cross the 7-byte ceiling and is omitted whole.
    let exact = vtt_structure_with_text(text, StructureBudget::with_ceilings(usize::MAX, 7));
    assert_eq!(exact.cues.len(), 1);
    assert_eq!(exact.cues[0].text, "one");
    assert!(exact.entries_truncated);
    assert!(exact.text_truncated);
    // Both cues fit exactly at the 8-byte boundary.
    let both = vtt_structure_with_text(text, StructureBudget::with_ceilings(usize::MAX, 8));
    assert_eq!(both.cues.len(), 2);
    assert!(!both.entries_truncated);
}

#[test]
fn vtt_structure_budget_charges_each_distinct_speaker_in_every_cue() {
    let text = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n\
<v A>a<v B>b<v C>c\n\n\
<v A>d<v B>e\n";
    // Cue 1 costs 1 cue + 3 speaker entries = 4 entries.
    let one = vtt_structure_with_text(text, StructureBudget::with_ceilings(4, usize::MAX));
    assert_eq!(one.cues.len(), 1);
    assert_eq!(one.cues[0].speakers, vec!["A", "B", "C"]);
    assert!(one.entries_truncated);
    // Repeating a voice in the same cue charges once.
    let repeat = vtt_structure_with_text(
        "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v A>a<v A>b\n",
        StructureBudget::with_ceilings(2, usize::MAX),
    );
    assert_eq!(repeat.cues.len(), 1);
    assert_eq!(repeat.cues[0].speakers, vec!["A"]);
}

#[test]
fn vtt_structure_budget_stops_speaker_staging_at_entry_refusal() {
    // A cue costs one entry, so two remaining entries admit only one distinct
    // speaker. The second speaker refuses the whole cue before a later depth
    // violation or later cue is scanned.
    let mut text = String::from("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v A>a<v B>b");
    text.push_str(&"<b>".repeat(65));
    text.push_str("\n\n00:00:03.000 --> 00:00:04.000\nlater\n");
    let structure = vtt_structure_with_text(&text, StructureBudget::with_ceilings(2, usize::MAX));
    assert!(structure.cues.is_empty());
    assert!(structure.entries_truncated);
    assert!(!structure.text_truncated);
    assert!(structure.unreadable_parts.is_empty());
}

#[test]
fn vtt_voice_names_stream_entity_decoding_and_whitespace_collapse() {
    let input = "WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n\
<v A&amp;B>one <v A&B>two <v A&#38;B>three <v  A   B  >four \
<v &#x1f600;>five <v &bogus;>six <v &#x;>seven\n";
    let structure = vtt_structure(input.as_bytes());
    assert_eq!(
        structure.cues[0].speakers,
        vec!["A&B", "A B", "\u{1F600}", "&bogus;", "&#x;"]
    );
    assert_eq!(structure.cues[0].text, "one two three four five six seven");
}

#[test]
fn vtt_voice_names_match_shared_unescape_past_the_name_window() {
    let suffix = "a".repeat(30);
    let input =
        format!("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v &amp{suffix};>one <v &amp;>two\n");
    let structure = vtt_structure(input.as_bytes());
    let raw = format!("&amp{suffix};");
    let expected = crate::html_impl::unescape(&raw);
    assert_eq!(
        structure.cues[0].speakers,
        vec![expected.into_owned(), "&".to_string()]
    );
    assert_eq!(structure.cues[0].text, "one two");
}

#[test]
fn vtt_entry_cap_omits_note_before_text_budget_is_consulted() {
    let structure = vtt_structure_with_text(
        "WEBVTT\n\nNOTE note body\n",
        StructureBudget::with_ceilings(0, 0),
    );
    assert!(structure.notes.is_empty());
    assert!(structure.entries_truncated);
    assert!(!structure.text_truncated);
}

#[test]
fn vtt_header_and_note_text_caps_omit_whole_entries() {
    let text = "WEBVTT H\n\nNOTE body\n\n00:00:01.000 --> 00:00:02.000\ncue\n";
    let note_overflow =
        vtt_structure_with_text(text, StructureBudget::with_ceilings(usize::MAX, 1));
    assert_eq!(note_overflow.header.as_deref(), Some("H"));
    assert!(note_overflow.notes.is_empty());
    assert!(note_overflow.cues.is_empty());
    assert!(note_overflow.entries_truncated);
    assert!(note_overflow.text_truncated);

    let header_overflow =
        vtt_structure_with_text(text, StructureBudget::with_ceilings(usize::MAX, 0));
    assert!(header_overflow.header.is_none());
    assert!(header_overflow.notes.is_empty());
    assert!(header_overflow.cues.is_empty());
    assert!(header_overflow.entries_truncated);
    assert!(header_overflow.text_truncated);
}

#[test]
fn vtt_structure_budget_charges_header_and_notes_and_caps_diagnostics() {
    let text = "WEBVTT Header\nLine\n\nNOTE note body\n\n\
00:00:01.000 --> 00:00:02.000\ncue\n";
    // header (1) + note (1) = 2 entries, cue is the third.
    let with_header_note =
        vtt_structure_with_text(text, StructureBudget::with_ceilings(2, usize::MAX));
    assert_eq!(with_header_note.header.as_deref(), Some("Header\nLine"));
    assert_eq!(with_header_note.notes, vec!["note body"]);
    assert!(with_header_note.cues.is_empty());
    assert!(with_header_note.entries_truncated);

    // Diagnostic cap: 101 stray blocks -> 100 diagnostics + entries_truncated.
    let mut many = String::from("WEBVTT\n\n");
    for idx in 0..101 {
        many.push_str(&format!("stray {idx}\n\n"));
    }
    let capped = vtt_structure_with_text(&many, StructureBudget::new());
    assert_eq!(capped.unreadable_parts.len(), MAX_UNREADABLE_PARTS);
    assert!(capped.entries_truncated);
}

#[test]
fn vtt_structure_budget_caps_metadata_fields_at_32768_scalars() {
    let huge = "\u{1F600}".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 5);
    let header_text = format!("WEBVTT {huge}\n\n");
    let header = vtt_structure_with_text(&header_text, StructureBudget::new());
    assert_eq!(
        header.header.as_ref().map(|h| h.chars().count()),
        Some(DEFAULT_STRUCTURE_FIELD_CHARS)
    );
    assert!(header.text_truncated);

    let cue_id_text = format!("WEBVTT\n\n{huge}\n00:00:01.000 --> 00:00:02.000\nhi\n");
    let cue_id = vtt_structure_with_text(&cue_id_text, StructureBudget::new());
    assert_eq!(
        cue_id.cues[0].cue_id.as_ref().map(|id| id.chars().count()),
        Some(DEFAULT_STRUCTURE_FIELD_CHARS)
    );
    assert!(cue_id.text_truncated);

    let speaker_text = format!("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v {huge}>hi\n");
    let speaker = vtt_structure_with_text(&speaker_text, StructureBudget::new());
    assert_eq!(
        speaker.cues[0].speakers[0].chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert!(speaker.text_truncated);

    let capped_but_omitted =
        vtt_structure_with_text(&cue_id_text, StructureBudget::with_ceilings(0, usize::MAX));
    assert!(capped_but_omitted.cues.is_empty());
    assert!(capped_but_omitted.entries_truncated);
    assert!(capped_but_omitted.text_truncated);

    let entity_name = "&amp;".repeat(DEFAULT_STRUCTURE_FIELD_CHARS);
    let entity_text = format!("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v {entity_name}>hi\n");
    let entity_speaker = vtt_structure_with_text(&entity_text, StructureBudget::new());
    assert_eq!(
        entity_speaker.cues[0].speakers[0].chars().count(),
        DEFAULT_STRUCTURE_FIELD_CHARS
    );
    assert!(!entity_speaker.text_truncated);
}

#[test]
fn vtt_structure_deduplicates_voices_before_capping_their_fields() {
    let prefix = "s".repeat(DEFAULT_STRUCTURE_FIELD_CHARS);
    let first = format!("{prefix}1");
    let second = format!("{prefix}2");
    let text = format!("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v {first}>one <v {second}>two\n");
    let structure = vtt_structure_with_text(&text, StructureBudget::new());
    assert_eq!(structure.cues[0].speakers.len(), 2);
    assert!(
        structure.cues[0]
            .speakers
            .iter()
            .all(|speaker| speaker.chars().count() == DEFAULT_STRUCTURE_FIELD_CHARS)
    );
    assert_eq!(structure.cues[0].speaker(), None);
    assert!(structure.text_truncated);
}

#[test]
fn vtt_depth_skips_preserve_speaker_cap_reporting() {
    let speaker = "s".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let mut text = format!("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n<v {speaker}>voice</v>");
    text.push_str(&"<b>".repeat(65));
    let structure = vtt_structure_with_text(&text, StructureBudget::new());
    assert!(structure.cues.is_empty());
    assert_eq!(structure.unreadable_parts.len(), 1);
    assert!(structure.text_truncated);
}

#[test]
fn vtt_depth_rejection_preserves_cap_on_the_rejected_voice_tag() {
    let speaker = "s".repeat(DEFAULT_STRUCTURE_FIELD_CHARS + 1);
    let mut text = String::from("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n");
    text.push_str(&"<b>".repeat(64));
    text.push_str(&format!("<v {speaker}>voice"));
    let structure = vtt_structure_with_text(&text, StructureBudget::new());
    assert!(structure.cues.is_empty());
    assert_eq!(structure.unreadable_parts.len(), 1);
    assert!(structure.text_truncated);
}

#[test]
fn vtt_cue_nesting_past_64_skips_only_that_cue() {
    let mut deep = String::from("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n");
    deep.push_str(&"<b>".repeat(65));
    deep.push_str("deep\n\n00:00:03.000 --> 00:00:04.000\nok\n");
    let structure = vtt_structure(deep.as_bytes());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "ok");
    assert_eq!(structure.unreadable_parts.len(), 1);
    assert!(structure.unreadable_parts[0].contains("depth"));

    let mut ok_depth = String::from("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n");
    ok_depth.push_str(&"<b>".repeat(64));
    ok_depth.push_str("ok");
    ok_depth.push_str(&"</b>".repeat(64));
    let structure = vtt_structure(ok_depth.as_bytes());
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "ok");
    assert!(structure.unreadable_parts.is_empty());
}

#[test]
fn huge_style_region_blocks_do_not_consume_budget() {
    let mut text = String::from("WEBVTT\n\nSTYLE\n");
    for _ in 0..20_000 {
        text.push_str("::cue { color: red }\n");
    }
    text.push_str(
        "\nREGION\nid:top\nwidth:50%\n\n\
00:00:01.000 --> 00:00:02.000\nseen\n",
    );
    let structure = vtt_structure_with_text(&text, StructureBudget::with_ceilings(1, 16));
    assert_eq!(structure.cues.len(), 1);
    assert_eq!(structure.cues[0].text, "seen");
    assert!(!structure.entries_truncated);
    assert!(!structure.text_truncated);
}

#[test]
fn adversarial_bare_angle_vtt_text_completes_and_stays_bounded() {
    let mut text = String::from("WEBVTT\n\n00:00:01.000 --> 00:00:02.000\n");
    text.push_str(&"<a ".repeat(50_000));
    let structure = vtt_structure_with_text(&text, StructureBudget::with_ceilings(1, 1_000_000));
    assert_eq!(structure.cues.len(), 1);
    assert!(structure.cues[0].text.is_empty());
}

#[test]
fn srt_entry_cap_omits_cue_before_text_budget_is_consulted() {
    let text = "1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    let structure = srt_structure_with_text(text, StructureBudget::with_ceilings(0, 0));
    assert!(structure.cues.is_empty());
    assert!(structure.entries_truncated);
    assert!(!structure.text_truncated);
}

#[test]
fn structure_budget_text_cap_on_srt_omits_cue_without_failing_closed() {
    let text = "1\n00:00:01,000 --> 00:00:02,000\nHello\n";
    let structure = srt_structure_with_text(text, StructureBudget::with_ceilings(usize::MAX, 2));
    assert!(structure.cues.is_empty());
    assert!(structure.entries_truncated);
    assert!(structure.text_truncated);
}
