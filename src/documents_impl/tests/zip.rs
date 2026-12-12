//! The office container audit: the container shapes it must pass and refuse at
//! fixture scale, the declared and inflated accounting, and the bounded ZIP
//! metadata sniffer that shares its directory walk.

use super::*;

// --- the oxide lane's decompression audit: the container shapes it
// must pass and refuse, at fixture scale. The gigabyte bombs are
// pinned end-to-end through the wheel in
// tests/test_documents_resource_bounds.py; these pin the parse and
// refusal logic itself on hand-built containers.

/// A minimal OPC-shaped zip: local headers, data, central directory,
/// EOCD, every offset and size honest unless `declare` overrides a
/// part's declared uncompressed size in the directory (the size-lie
/// shape). A method-8 part carries its content deflate-compressed (the
/// reader's method 8), anything else stored.
pub(super) fn zip_container(parts: &[(&str, u16, &[u8], Option<u32>)]) -> Vec<u8> {
    use std::io::Write as _;

    let mut out = Vec::new();
    let mut records: Vec<(u32, String, u16, u32, u32)> = Vec::new();
    for (name, method, content, _declare) in parts {
        let (data, csize, actual) = match *method {
            8 => {
                let mut encoder =
                    flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
                encoder.write_all(content).unwrap();
                let data = encoder.finish().unwrap();
                let len = data.len() as u32;
                (data, len, len)
            }
            _ => {
                let len = content.len() as u32;
                (content.to_vec(), len, len)
            }
        };
        records.push((out.len() as u32, name.to_string(), *method, csize, actual));
        out.extend_from_slice(&ZIP_LOCAL_HEADER_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&csize.to_le_bytes());
        out.extend_from_slice(&actual.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(&data);
    }
    let cd_offset = out.len() as u32;
    for (offset, name, method, csize, actual) in &records {
        let declared = declare_of(parts, name).unwrap_or(*actual);
        out.extend_from_slice(&ZIP_CENTRAL_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&csize.to_le_bytes());
        out.extend_from_slice(&declared.to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
    }
    let cd_size = out.len() as u32 - cd_offset;
    out.extend_from_slice(&ZIP_EOCD_SIG);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&(records.len() as u16).to_le_bytes());
    out.extend_from_slice(&(records.len() as u16).to_le_bytes());
    out.extend_from_slice(&cd_size.to_le_bytes());
    out.extend_from_slice(&cd_offset.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

/// The `declare` override of the named part (the builder's own table,
/// keyed by name so the central-directory loop above can stay a flat
/// walk).
pub(super) fn declare_of(parts: &[(&str, u16, &[u8], Option<u32>)], name: &str) -> Option<u32> {
    parts
        .iter()
        .find(|(part, ..)| *part == name)
        .and_then(|(.., declare)| *declare)
}

#[test]
fn oxide_audit_passes_a_legit_container() {
    // A docx-shaped container at fixture scale: stored meta parts and
    // a deflated document part, every size honest. Both audit stages
    // must clear it (the Python corpus pins the end-to-end convert on
    // the engines' own bytes).
    let mut document = b"<w:document><w:body><w:p><w:r><w:t>Quarterly Review</w:t>".to_vec();
    document.extend(std::iter::repeat_n(b'x', 64 * 1024));
    document.extend_from_slice(b"</w:t></w:r></w:p></w:body></w:document>");
    let container = zip_container(&[
        ("[Content_Types].xml", 0, b"<Types/>".as_slice(), None),
        ("_rels/.rels", 0, b"<Relationships/>".as_slice(), None),
        ("word/document.xml", 8, &document, None),
    ]);
    assert!(audit_oxide_container(&container).is_ok());
}

#[test]
fn oxide_audit_refuses_a_multi_part_bomb_on_declared_sizes() {
    // Two parts declaring 300 MiB each: both are under office_oxide
    // 0.1.17's 512 MiB per-part cap and 2 GiB package-wide account, so
    // tors's stricter 512 MiB total ceiling catches the container. The
    // declared pass refuses without inflating a byte, naming the part
    // that breaches, the sum, and the ceiling's own number.
    let tiny = b"<w:document/>";
    let container = zip_container(&[
        ("word/document.xml", 0, tiny, Some(300 * 1024 * 1024)),
        ("word/header1.xml", 0, tiny, Some(300 * 1024 * 1024)),
    ]);
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&container) else {
        panic!("the multi-part bomb must be refused");
    };
    assert!(what.contains("decompression limit exceeded"), "{what}");
    assert!(what.contains("536870912"), "{what}");
    assert!(what.contains("word/header1.xml"), "{what}");
}

#[test]
fn oxide_audit_counts_the_inflated_bytes_exactly() {
    // The actual pass's number is the inflated count (the reader's own
    // take discipline, mirrored): a deflated part counts its content
    // length, a stored one its span.
    let mut content = Vec::new();
    for _ in 0..6_000 {
        content.extend_from_slice(b"<w:t>quarterly</w:t>");
    }
    let container = zip_container(&[("word/document.xml", 8, &content, None)]);
    let parts = zip_parts(&container).unwrap().unwrap();
    assert_eq!(parts.len(), 1);
    let count = part_inflated_bytes(&container, &parts[0], u64::MAX).unwrap();
    assert_eq!(count, content.len() as u64);
    let stored = zip_container(&[("word/document.xml", 0, &content, None)]);
    let parts = zip_parts(&stored).unwrap().unwrap();
    assert_eq!(
        part_inflated_bytes(&stored, &parts[0], u64::MAX).unwrap(),
        content.len() as u64
    );
}

#[test]
fn oxide_audit_inflates_only_one_byte_past_the_remaining_budget() {
    // The per-part inflate stops at `remaining + 1` bytes: that one byte
    // is what lets the audit refuse, and reading further only burns CPU
    // on a container already known to be over the ceiling. The stored
    // path stays O(1) whatever the budget (`span.len()`), because a
    // stored part's size is its span, not an inflate to perform.
    let mut content = Vec::new();
    for _ in 0..6_000 {
        content.extend_from_slice(b"<w:t>quarterly</w:t>");
    }
    let container = zip_container(&[("word/document.xml", 8, &content, None)]);
    let parts = zip_parts(&container).unwrap().unwrap();
    assert_eq!(
        part_inflated_bytes(&container, &parts[0], 1024).unwrap(),
        1025,
        "a deflated part counts at most `remaining + 1` bytes"
    );
    assert_eq!(
        part_inflated_bytes(&container, &parts[0], 0).unwrap(),
        1,
        "a spent budget still proves the breach with one byte"
    );
    assert_eq!(
        part_inflated_bytes(&container, &parts[0], content.len() as u64 + 7).unwrap(),
        content.len() as u64,
        "a budget the part fits in returns the part's own size"
    );
    let stored = zip_container(&[("word/document.xml", 0, &content, None)]);
    let parts = zip_parts(&stored).unwrap().unwrap();
    assert_eq!(
        part_inflated_bytes(&stored, &parts[0], 0).unwrap(),
        content.len() as u64,
        "a stored part's count is its span, whatever the budget"
    );
}

#[test]
fn oxide_audit_refuses_past_the_ceiling_with_the_remaining_budget_spent() {
    // Fixture-scale ceilings drive the real two-stage audit over real
    // containers: a first part that spends the whole ceiling leaves the
    // second one no budget, and the outer refusal is the same message a
    // part inflating past a healthy budget produces. The empty part case
    // is the boundary: nothing more inflates, so the container is not
    // refused for inflation (the engine's own missing-part error is what
    // such a container meets next).
    const CEILING: u64 = 64 * 1024;
    let filler = b"x".repeat(CEILING as usize);
    let document = b"<w:document/>".as_slice();
    let container = zip_container(&[
        ("word/header1.xml", 8, &filler, Some(4)),
        ("word/document.xml", 8, document, Some(4)),
    ]);
    let Err(DocumentError::Convert(what)) = audit_oxide_container_within(&container, CEILING)
    else {
        panic!("a part past a spent budget must be refused");
    };
    assert!(
        what.contains("the container's parts inflate past"),
        "{what}"
    );
    assert!(what.contains(&format!("{CEILING}-byte ceiling")), "{what}");
    assert!(what.contains("declared sizes sum to only 8"), "{what}");

    let empty_part = zip_container(&[
        ("word/header1.xml", 8, &filler, Some(4)),
        ("word/document.xml", 8, b"".as_slice(), Some(0)),
    ]);
    assert!(audit_oxide_container_within(&empty_part, CEILING).is_ok());
}

#[test]
fn oxide_audit_refuses_a_method_it_cannot_bound() {
    // An entry whose compression method the audit cannot inflate is a
    // reader error today; the audit refuses it up front with the same
    // outcome and the method named, rather than passing an unbounded
    // part on to the engine.
    let container = zip_container(&[("word/document.xml", 99, b"x", None)]);
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&container) else {
        panic!("an unboundable method must be refused");
    };
    assert!(what.contains("compression method 99"), "{what}");
}

#[test]
fn oxide_audit_skips_non_zip_bytes_and_refuses_unresolvable_ones() {
    // No end-of-directory signature anywhere: not a zip, the reader's
    // own error path stands (OLE bytes take the same skip through the
    // container check). An end-of-directory signature that never
    // resolves to a directory is refused, never skipped: the reader's
    // directory search is more tolerant than the audit's parse, and a
    // container the engine can open while the audit cannot is the
    // evasion shape.
    assert!(audit_oxide_container(b"not a zip at all").is_ok());
    let mut empty_directory = b"PK\x05\x06".to_vec();
    empty_directory.extend_from_slice(&0u16.to_le_bytes()); // disk
    empty_directory.extend_from_slice(&0u16.to_le_bytes()); // cd disk
    empty_directory.extend_from_slice(&1u16.to_le_bytes()); // one entry
    empty_directory.extend_from_slice(&1u16.to_le_bytes());
    empty_directory.extend_from_slice(&0u32.to_le_bytes()); // size
    empty_directory.extend_from_slice(&0u32.to_le_bytes()); // offset
    empty_directory.extend_from_slice(&0u16.to_le_bytes()); // comment
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&empty_directory) else {
        panic!("zip signatures that resolve to nothing must be refused");
    };
    assert!(what.contains("zip directory did not parse"), "{what}");
}

#[test]
fn zip_parts_deduplicates_repeated_eocd_candidates_and_caps_amplification() {
    // Build a valid minimal DOCX with 50 entries and append 200 valid
    // duplicate EOCD records whose comments swallow later records.
    let mut entries: Vec<(String, Vec<u8>)> = vec![
            (
                "[Content_Types].xml".into(),
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#.to_vec(),
            ),
            (
                "_rels/.rels".into(),
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#.to_vec(),
            ),
            (
                "word/document.xml".into(),
                br#"<?xml version="1.0"?><w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>hello</w:t></w:r></w:p></w:body></w:document>"#.to_vec(),
            ),
        ];
    for i in 0..47 {
        entries.push((format!("junk/{i}.bin"), vec![b'x']));
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(n, b)| (n.as_str(), b.as_slice()))
        .collect();
    let base_zip = zip_of(&refs);
    let cd_offset = base_zip
        .windows(4)
        .position(|w| w == ZIP_CENTRAL_SIG)
        .expect("central directory signature present");
    let records = entries.len() as u16;
    let mut tail = Vec::new();
    for _ in 0..200 {
        let mut rec = Vec::with_capacity(22 + tail.len());
        rec.extend_from_slice(&ZIP_EOCD_SIG);
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&records.to_le_bytes());
        rec.extend_from_slice(&records.to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&(cd_offset as u32).to_le_bytes());
        rec.extend_from_slice(&(tail.len() as u16).to_le_bytes());
        rec.extend_from_slice(&tail);
        tail = rec;
    }
    let mut duplicated = base_zip.clone();
    duplicated.extend_from_slice(&tail);

    // Deduplication yields exactly the 50 unique entries, not 201 * 50.
    let parts = zip_parts(&duplicated).unwrap().unwrap();
    assert_eq!(parts.len(), entries.len());
    let converted = to_markdown(duplicated, None, Some("docx"), Backend::Oxide, None).unwrap();
    assert!(converted.output.contains("hello"), "{}", converted.output);

    // Varying-delta EOCD records targeting the same CD with distinct
    // prepend offsets cannot amplify past the cumulative record budget.
    let mut varying_tail = Vec::new();
    for delta in 1u32..=120 {
        let stated_offset = (cd_offset as u32).saturating_sub(delta);
        let mut rec = Vec::with_capacity(22 + varying_tail.len());
        rec.extend_from_slice(&ZIP_EOCD_SIG);
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&0u16.to_le_bytes());
        rec.extend_from_slice(&records.to_le_bytes());
        rec.extend_from_slice(&records.to_le_bytes());
        rec.extend_from_slice(&0u32.to_le_bytes());
        rec.extend_from_slice(&stated_offset.to_le_bytes());
        rec.extend_from_slice(&(varying_tail.len() as u16).to_le_bytes());
        rec.extend_from_slice(&varying_tail);
        varying_tail = rec;
    }
    let mut hostile = base_zip;
    hostile.extend_from_slice(&varying_tail);
    match zip_parts(&hostile) {
        Err(ZipAuditError::DirectoryUnparsed { why }) => {
            assert!(why.contains("central-directory audit budget"), "{why}");
        }
        Err(other) => panic!("expected DirectoryUnparsed, got {other:?}"),
        Ok(_) => panic!("excessive varying-delta EOCDs must fail closed"),
    }
}

#[test]
fn sniff_bounds_zip_metadata_decompression_while_preserving_large_body_ooxml() {
    // Oversized deflated `mimetype` (> 4 KiB cap, even when declaring a
    // tiny uncompressed size): sniff returns None without inflating the
    // full payload.
    let big_mime = vec![b'a'; 16 * 1024];
    let mime_bomb = zip_container(&[("mimetype", 8, &big_mime, Some(100))]);
    assert_eq!(sniff(&mime_bomb), None);

    // Oversized deflated `[Content_Types].xml` (> 2 MiB cap, even when
    // declaring a tiny uncompressed size): sniff returns None without
    // inflating past the sniff cap.
    let big_ct = vec![b' '; 3 * 1024 * 1024];
    let ct_bomb = zip_container(&[
            (
                "_rels/.rels",
                0,
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
                None,
            ),
            ("[Content_Types].xml", 8, &big_ct, Some(100)),
        ]);
    assert_eq!(sniff(&ct_bomb), None);

    // Legitimate DOCX with a > 3 MiB deflated `word/document.xml` body
    // still sniffs as "docx" because metadata resolves it without
    // inflating the document body.
    let big_body = vec![b'x'; 3 * 1024 * 1024];
    let large_docx = zip_container(&[
            (
                "[Content_Types].xml",
                0,
                br#"<?xml version="1.0"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/></Types>"#,
                None,
            ),
            (
                "_rels/.rels",
                0,
                br#"<?xml version="1.0"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships"><Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/></Relationships>"#,
                None,
            ),
            ("word/document.xml", 8, &big_body, Some(3 * 1024 * 1024)),
        ]);
    assert_eq!(sniff(&large_docx), Some("docx"));
}
