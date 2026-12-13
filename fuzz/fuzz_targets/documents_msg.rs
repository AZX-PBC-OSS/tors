//! Outlook `.msg` extraction and MS-OXRTFCP decompression never panic,
//! exceed their declared caps, or break their payload contract on arbitrary
//! bytes.
//!
//! Two hostile-input lanes meet here. The first drives an arbitrary OLE2/
//! MAPI container through the public `documents_impl` surfaces the Python
//! layer calls — sniffing, both conversions, the structure payload, and the
//! geometry probes — and checks the payload's invariants. The second feeds
//! arbitrary bytes straight into the bounded MS-OXRTFCP (`LZFu`/`MELA`)
//! decompressor, where a declared four-gigabyte expansion or a
//! self-overlapping ring-buffer reference would surface.
//!
//! Every container call names the format explicitly. Content sniffing can
//! report `pdf` for bytes that merely begin like one, and handing that answer
//! to a conversion reaches `pdf_oxide`'s uncapped recursive parser — the
//! reason the non-PDF targets never pass `format = None` either.
//!
//! Errors are the expected answer for malformed or unrecognized input; only
//! panics, unbounded growth, and contract violations are bugs. The tracked
//! seed corpus (`fuzz/seeds/documents_msg/`) carries the protocol's two
//! published `LZFu` examples, an uncompressed `MELA` stream, and three messages
//! from the Python fixture builder in `tests/documents.py`: its
//! `generate_msg_structure` fixture (recipients, attachments, both body
//! parts), a minimal subject/body/recipient message, and a message carrying
//! a UTF-16LE (`PtypString`) `PR_HTML` body. Random bytes
//! effectively never spell a valid CFB directory, so without them a short
//! pass would only ever reach the refusal paths.

#![no_main]

use libfuzzer_sys::fuzz_target;
use tors::documents_impl::{
    Backend, ConvertOptions, StructureOptions, StructurePayload, document_structure, has_macros,
    page_geometry, page_images, page_layout, page_tables, page_text_chars, sniff, to_markdown_with,
    to_text_with,
};
use tors::msg_impl::{self, MsgStructure};
use tors::pdf_impl::ImageDecode;

/// The format every container surface is asked for. `None` would let content
/// sniffing route a hostile byte string into `pdf_oxide`.
const FORMAT: &str = "msg";

/// Keep each fuzz execution cheap by capping individual inputs at 64 KiB
/// (with the tracked seed corpus libFuzzer already infers an 8 KiB ceiling
/// from the largest seed unless started with a larger `-max_len`). Because
/// this cap sits below the multi-MiB stream, directory, and input ceilings,
/// unit and resource-bound fixtures own those MiB-scale limits while this
/// target focuses on parser and decompressor safety across malformed shapes.
const MAX_INPUT_BYTES: usize = 64 * 1024;

fuzz_target!(|data: &[u8]| {
    if data.len() > MAX_INPUT_BYTES {
        return;
    }
    check_container_surfaces(data);
    check_decompressor(data);
});

/// Sniffing, both conversions, the structure payload, and the geometry probes
/// over arbitrary bytes.
fn check_container_surfaces(data: &[u8]) {
    // Sniffing and macro detection see bytes of every format; exercise both
    // on every mutant to ensure neither panics.
    let _ = sniff(data);
    let _ = has_macros(data);

    let markdown = to_markdown_with(
        data.to_vec(),
        None,
        Some(FORMAT),
        Backend::Auto,
        None,
        ConvertOptions::default(),
    );
    // `to_text` is `to_markdown` with the Markdown stripped, so the two must
    // agree on whether the message is readable at all.
    let text = to_text_with(
        data.to_vec(),
        None,
        Some(FORMAT),
        Backend::Auto,
        None,
        ConvertOptions::default(),
    );
    match (markdown, text) {
        (Ok(markdown), Ok(text)) => {
            assert_eq!(markdown.format, FORMAT);
            assert_eq!(text.format, FORMAT);
        }
        (Ok(_), Err(err)) => panic!("to_text refused a message to_markdown converted: {err}"),
        (Err(_), Ok(_)) => panic!("to_markdown refused a message to_text converted"),
        (Err(_), Err(_)) => {}
    }

    check_structure(data);
    check_geometry_probes(data);
}

/// The structure payload respects the parser's caps and its own documented
/// contract, and a second parse of the same bytes is identical: nothing in it
/// may depend on hash iteration order or a clock.
fn check_structure(data: &[u8]) {
    let options = StructureOptions::default();
    let Ok(report) = document_structure(data.to_vec(), None, Some(FORMAT), Backend::Auto, &options)
    else {
        return;
    };
    assert_eq!(report.format, FORMAT);
    let StructurePayload::Msg(structure) = &report.payload else {
        panic!("an explicit msg format produced a non-msg payload");
    };
    check_structure_invariants(structure);

    let again = document_structure(data.to_vec(), None, Some(FORMAT), Backend::Auto, &options)
        .expect("a message that parsed once must parse again");
    assert_eq!(report, again, "document_structure is not deterministic");
}

/// The bounds the payload promises every consumer.
fn check_structure_invariants(structure: &MsgStructure) {
    let recipients = structure.to.len() + structure.cc.len() + structure.bcc.len();
    assert!(
        recipients <= msg_impl::MAX_RECIPIENT_COUNT as usize,
        "the recipient cap was not enforced: {recipients} entries"
    );
    assert!(
        structure.attachments.len() <= msg_impl::MAX_ATTACHMENT_COUNT as usize,
        "the attachment cap was not enforced: {} entries",
        structure.attachments.len()
    );
    assert!(
        structure.unreadable_parts.len() <= msg_impl::MAX_UNREADABLE_PARTS,
        "the unreadable-parts cap was not enforced: {} entries",
        structure.unreadable_parts.len()
    );
    // `entries_truncated` is deliberately not asserted against the list
    // lengths: a loss list of exactly the cap was never truncated, and a
    // declared over-cap count marks truncation even when few entries
    // materialized, so neither direction is a contract.
    let selected = if structure.body_html.is_some() {
        "html"
    } else if structure.has_rtf {
        "rtf"
    } else if structure.body_text.is_some() {
        "plain"
    } else {
        "none"
    };
    assert_eq!(
        structure.body_format, selected,
        "body_format must name the body part the property table selects"
    );
}

/// Every geometry probe serves `.msg` on the no-geometry row: one
/// whole-message entry and no page geometry, without parsing the bytes. A lane
/// that routed a message to a page parser would refuse these bytes or reach
/// `pdf_oxide`.
fn check_geometry_probes(data: &[u8]) {
    let options = ConvertOptions::default();

    let geometry = page_geometry(data.to_vec(), None, Some(FORMAT), Backend::Auto, &options)
        .expect("explicit msg geometry must take the single-flow row");
    assert_eq!(geometry, vec![None], "a message carries no page geometry");

    let layout = page_layout(
        data.to_vec(),
        None,
        Some(FORMAT),
        Backend::Auto,
        None,
        &options,
    )
    .expect("explicit msg layout must take the single-flow row");
    assert_eq!(layout.len(), 1, "the .msg unit is the whole message");
    assert_eq!(layout[0].format, FORMAT);
    assert!(layout[0].geometry.is_none());

    let tables = page_tables(
        data.to_vec(),
        None,
        Some(FORMAT),
        Backend::Auto,
        None,
        &options,
    )
    .expect("explicit msg tables must take the single-flow row");
    assert_eq!(tables.len(), 1, "the .msg unit is the whole message");
    assert_eq!(tables[0].format, FORMAT);
    assert!(tables[0].geometry.is_none());

    let images = page_images(
        data.to_vec(),
        None,
        Some(FORMAT),
        Backend::Auto,
        None,
        &options,
        ImageDecode::None,
        None,
    )
    .expect("explicit msg images must take the single-flow row");
    assert_eq!(images.len(), 1, "the .msg unit is the whole message");
    assert_eq!(images[0].format, FORMAT);
    assert!(images[0].geometry.is_none());

    let chars = page_text_chars(
        data.to_vec(),
        None,
        Some(FORMAT),
        Backend::Auto,
        None,
        &options,
    )
    .expect("explicit msg text chars must take the single-flow row");
    assert_eq!(chars.len(), 1, "the .msg unit is the whole message");
    assert_eq!(chars[0].format, FORMAT);
    assert!(chars[0].geometry.is_none());
}

/// Arbitrary bytes straight into the decompressor: a hostile header may claim
/// an oversized expansion, a reference may point past the write position, and
/// a self-overlapping copy may run to the cap. All of them either fail closed
/// or stop at `MAX_RTF_DECOMPRESSED_BYTES`.
fn check_decompressor(data: &[u8]) {
    if let Ok(output) = msg_impl::decompress_rtf(data) {
        assert!(
            output.len() <= msg_impl::MAX_RTF_DECOMPRESSED_BYTES,
            "decompression exceeded the {}-byte cap with {} bytes",
            msg_impl::MAX_RTF_DECOMPRESSED_BYTES,
            output.len()
        );
    }
}
