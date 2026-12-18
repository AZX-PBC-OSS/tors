//! Structure-payload invariants shared by the transcript fuzz targets.
//!
//! `documents_nonpdf` reaches the VTT/SRT payload through the framed
//! `NonPdfFormat` dispatch while `documents_vtt` drives arbitrary raw bytes
//! through the public surfaces, so both must enforce the same published
//! contract: contiguous cue indices, dialect metadata rules, bounded
//! metadata fields, and the shared `StructureBudget` entry/byte accounting.

use std::collections::HashSet;

use tors::documents_impl::{
    DEFAULT_STRUCTURE_FIELD_CHARS, MAX_STRUCTURE_ENTRIES, MAX_STRUCTURE_TEXT_BYTES, VttStructure,
};

/// Mirrors the private `documents_impl::budget::MAX_UNREADABLE_PARTS`
/// diagnostic cap (fixed at 100 by the published VttStructure contract).
const MAX_UNREADABLE_PARTS: usize = 100;

fn assert_no_nul(text: &str, label: &str) {
    assert!(
        !text.contains('\0'),
        "emitted {label} leaked a NUL scalar: {text:?}"
    );
}

fn charge_metadata_field(text: &str, label: &str) {
    let scalars = text.chars().count();
    assert!(
        scalars <= DEFAULT_STRUCTURE_FIELD_CHARS,
        "{label} exceeded the per-field cap: {scalars} scalars"
    );
    assert_no_nul(text, label);
}

/// Assert the published `VttStructure` contract for `format` (`"vtt"` or
/// `"srt"`). Inverted and nonmonotonic cue timings are valid parser output,
/// so this deliberately never asserts `start_ms <= end_ms` or monotonic
/// `start_ms`.
pub fn assert_structure_contract(structure: &VttStructure, format: &str) {
    assert!(
        matches!(format, "vtt" | "srt"),
        "transcript structure contract requires the wire format, got {format:?}"
    );

    let mut entries = 0usize;
    let mut text_bytes = 0usize;

    if let Some(header) = &structure.header {
        entries = entries.saturating_add(1);
        charge_metadata_field(header, "vtt header");
        text_bytes = text_bytes.saturating_add(header.len());
    }
    for note in &structure.notes {
        entries = entries.saturating_add(1);
        assert_no_nul(note, "vtt note");
        text_bytes = text_bytes.saturating_add(note.len());
    }
    assert!(
        structure.unreadable_parts.len() <= MAX_UNREADABLE_PARTS,
        "unreadable_parts exceeded MAX_UNREADABLE_PARTS ({MAX_UNREADABLE_PARTS}): {}",
        structure.unreadable_parts.len()
    );
    for part in &structure.unreadable_parts {
        entries = entries.saturating_add(1);
        charge_metadata_field(part, "vtt unreadable_parts");
        text_bytes = text_bytes.saturating_add(part.len());
    }

    for (position, cue) in structure.cues.iter().enumerate() {
        assert_eq!(
            cue.index, position,
            "cue indices must be contiguous 0..cues.len() in document order"
        );
        entries = entries.saturating_add(1);
        text_bytes = text_bytes.saturating_add(cue.text.len());
        assert_no_nul(&cue.text, "cue text");
        if let Some(cue_id) = &cue.cue_id {
            charge_metadata_field(cue_id, "cue_id");
            text_bytes = text_bytes.saturating_add(cue_id.len());
        }
        let mut seen = HashSet::with_capacity(cue.speakers.len());
        for speaker in &cue.speakers {
            assert!(
                !speaker.is_empty(),
                "cue {position}: speakers must be nonempty"
            );
            charge_metadata_field(speaker, "speaker");
            if !seen.insert(speaker.as_str()) {
                // Identity is deduplicated before the display field is capped,
                // so distinct full names can legitimately share this prefix.
                assert_eq!(
                    speaker.chars().count(),
                    DEFAULT_STRUCTURE_FIELD_CHARS,
                    "cue {position}: duplicate uncapped speaker {speaker:?}"
                );
            }
            entries = entries.saturating_add(1);
            text_bytes = text_bytes.saturating_add(speaker.len());
        }
        assert_eq!(
            cue.speaker().is_some(),
            cue.speakers.len() == 1,
            "cue {position}: speaker() must be Some iff exactly one speaker is present"
        );
    }

    if format == "srt" {
        assert!(
            structure.header.is_none(),
            "SRT must never emit a WebVTT header"
        );
        assert!(
            structure.notes.is_empty(),
            "SRT must never emit WebVTT NOTE bodies"
        );
        for (position, cue) in structure.cues.iter().enumerate() {
            assert!(
                cue.speakers.is_empty(),
                "SRT cue {position} must never infer speakers"
            );
        }
    }

    assert!(
        entries <= MAX_STRUCTURE_ENTRIES,
        "emitted transcript entries exceeded MAX_STRUCTURE_ENTRIES ({MAX_STRUCTURE_ENTRIES}): {entries}"
    );
    assert!(
        text_bytes <= MAX_STRUCTURE_TEXT_BYTES,
        "emitted transcript text exceeded MAX_STRUCTURE_TEXT_BYTES ({MAX_STRUCTURE_TEXT_BYTES}): {text_bytes}"
    );
}
