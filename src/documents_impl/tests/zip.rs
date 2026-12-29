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
    let entries: Vec<Entry<'_>> = parts
        .iter()
        .map(|(name, method, body, declare)| Entry {
            name,
            body,
            method: *method,
            declare: declare.map(u64::from),
            ..Entry::honest(name, body, *method)
        })
        .collect();
    assemble(&entries)
}

/// One entry of a hand-built container, with every field the local header
/// could disagree with its central record on (and the two size declarations)
/// kept apart. The concise [`zip_container`] table builds honest entries;
/// the local/central smuggling fixtures below set the disagreements
/// explicitly.
pub(super) struct Entry<'a> {
    pub(super) name: &'a str,
    pub(super) body: &'a [u8],
    /// The compression method both records carry unless `local_method` lies.
    pub(super) method: u16,
    /// The central record's declared uncompressed size (`None`: the real
    /// one).
    pub(super) declare: Option<u64>,
    /// The central record's declared compressed size (`None`: the real one).
    pub(super) declare_compressed: Option<u64>,
    /// The format's general-purpose flags in the central record.
    pub(super) flags: u16,
    /// Names the local header's file name instead of `name`.
    pub(super) local_name: Option<&'a str>,
    /// The compression method written into the local header only.
    pub(super) local_method: Option<u16>,
    /// The general-purpose flags written into the local header only.
    pub(super) local_flags: u16,
    /// Writes bit 3 in both records and zero CRC/sizes in the local header:
    /// the streaming-writer shape.
    pub(super) streaming: bool,
}

impl<'a> Entry<'a> {
    pub(super) fn honest(name: &'a str, body: &'a [u8], method: u16) -> Self {
        Self {
            name,
            body,
            method,
            declare: None,
            declare_compressed: None,
            flags: 0,
            local_name: None,
            local_method: None,
            local_flags: 0,
            streaming: false,
        }
    }
}

/// Write `entries` as a whole ZIP container: locals, data, central directory,
/// end-of-directory record.
type AssembledRecord<'e, 'a> = (u32, &'e Entry<'a>, Vec<u8>, u64, u64, u32);

pub(super) fn assemble(entries: &[Entry<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut records: Vec<AssembledRecord<'_, '_>> = Vec::new();
    for entry in entries {
        let (data, compressed_size) = match entry.method {
            8 => {
                let data = deflate(entry.body);
                let len = data.len() as u64;
                (data, len)
            }
            _ => (entry.body.to_vec(), entry.body.len() as u64),
        };
        let actual = entry.body.len() as u64;
        let crc = crc32fast::hash(entry.body);
        let offset = out.len() as u32;
        let local_name = entry.local_name.unwrap_or(entry.name).as_bytes();
        let local_flags = entry.local_flags | if entry.streaming { 0x08 } else { 0 };
        let (local_compressed, local_uncompressed) = if entry.streaming {
            (0u64, 0u64)
        } else {
            (compressed_size, actual)
        };
        out.extend_from_slice(&ZIP_LOCAL_HEADER_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&local_flags.to_le_bytes());
        out.extend_from_slice(&entry.local_method.unwrap_or(entry.method).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(local_compressed as u32).to_le_bytes());
        out.extend_from_slice(&(local_uncompressed as u32).to_le_bytes());
        out.extend_from_slice(&(local_name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(local_name);
        out.extend_from_slice(&data);
        records.push((offset, entry, data, compressed_size, actual, crc));
    }
    let cd_offset = out.len() as u32;
    for (offset, entry, _data, compressed_size, actual, crc) in &records {
        let name = entry.name.as_bytes();
        let declared = entry.declare.unwrap_or(*actual);
        let declared_compressed = entry.declare_compressed.unwrap_or(*compressed_size);
        let flags = entry.flags | if entry.streaming { 0x08 } else { 0 };
        out.extend_from_slice(&ZIP_CENTRAL_SIG);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&flags.to_le_bytes());
        out.extend_from_slice(&entry.method.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&(declared_compressed as u32).to_le_bytes());
        out.extend_from_slice(&(declared as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&offset.to_le_bytes());
        out.extend_from_slice(name);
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

/// Deflate-compress `body` exactly as [`Entry`] would, so a fixture can name
/// the real compressed stream a part carries.
fn deflate(body: &[u8]) -> Vec<u8> {
    use std::io::Write as _;
    let mut encoder =
        flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(body).unwrap();
    encoder.finish().unwrap()
}

/// One part's inflated byte count under `limits` and a fresh scratch buffer.
fn inflated_of(
    container: &[u8],
    part: &ZipPart<'_>,
    remaining: u64,
    limits: &ZipAuditLimits,
) -> Result<u64, ZipAuditError> {
    let mut scratch = vec![0u8; 64 * 1024];
    part_inflated_bytes(container, part, remaining, limits, &mut scratch)
}

/// `limits` with only the named dials changed: every fixture-scale test says
/// which bound it exercises and keeps the rest of the production posture.
fn limits_with(tune: impl FnOnce(&mut ZipAuditLimits)) -> ZipAuditLimits {
    let mut limits = ZipAuditLimits::DEFAULT;
    tune(&mut limits);
    limits
}

/// Insert `padding` between the last part's data and the central directory,
/// rebasing the end record's directory offset: the shape a part whose
/// declared compressed span is wider than its deflate stream has.
fn pad_before_directory(container: &[u8], padding: &[u8]) -> Vec<u8> {
    let eocd = container.len() - 22;
    let cd_offset =
        u32::from_le_bytes(container[eocd + 16..eocd + 20].try_into().unwrap()) as usize;
    let mut out = container[..cd_offset].to_vec();
    out.extend_from_slice(padding);
    out.extend_from_slice(&container[cd_offset..]);
    let at = out.len() - 22 + 16;
    let rebased = (cd_offset + padding.len()) as u32;
    out[at..at + 4].copy_from_slice(&rebased.to_le_bytes());
    out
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
fn oxide_audit_refuses_one_part_over_the_per_part_ceiling() {
    // One stored part declaring 130 MiB: under the 512 MiB total ceiling and
    // under the 1544x a 130 MiB declaration from 90 KiB would claim (the
    // ratio check never sees it), over the 128 MiB per-part ceiling. The
    // declared pass refuses without inflating a byte, naming the part and the
    // per-part ceiling's own number.
    let tiny = b"<w:document/>";
    let container = zip_container(&[("word/document.xml", 0, tiny, Some(130 * 1024 * 1024))]);
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&container) else {
        panic!("a part past the per-part ceiling must be refused");
    };
    assert!(what.contains("decompression limit exceeded"), "{what}");
    assert!(what.contains("134217728"), "{what}");
    assert!(what.contains("word/document.xml"), "{what}");
}

#[test]
fn oxide_audit_refuses_the_total_ceiling_across_parts() {
    // Parts declaring exactly 16 MiB each are exempt from the ratio heuristic
    // (its floor, not past it), so only the total ceiling can catch the
    // container: 32 parts sum to exactly the 512 MiB ceiling and are admitted,
    // and a 33rd takes it past. The declared pass refuses without inflating a
    // byte, naming the ceiling's own number.
    let tiny = b"<w:document/>";
    let names: Vec<String> = (0..33)
        .map(|index| format!("word/part{index}.xml"))
        .collect();
    let parts_at = |count: usize| -> Vec<(&str, u16, &[u8], Option<u32>)> {
        names[..count]
            .iter()
            .map(|name| (name.as_str(), 0, tiny.as_slice(), Some(16 * 1024 * 1024)))
            .collect()
    };
    assert!(
        audit_oxide_container(&zip_container(&parts_at(32))).is_ok(),
        "a container of exactly the total ceiling is admitted"
    );
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&zip_container(&parts_at(33)))
    else {
        panic!("a container past the total ceiling must be refused");
    };
    assert!(what.contains("decompression limit exceeded"), "{what}");
    assert!(what.contains("536870912"), "{what}");
    assert!(what.contains("across all parts"), "{what}");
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
    let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
    assert_eq!(parts.len(), 1);
    let count = inflated_of(&container, &parts[0], u64::MAX, &ZipAuditLimits::DEFAULT).unwrap();
    assert_eq!(count, content.len() as u64);
    let stored = zip_container(&[("word/document.xml", 0, &content, None)]);
    let parts = zip_parts(&stored, usize::MAX).unwrap().unwrap();
    assert_eq!(
        inflated_of(&stored, &parts[0], u64::MAX, &ZipAuditLimits::DEFAULT).unwrap(),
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
    let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
    let limits = ZipAuditLimits::DEFAULT;
    assert_eq!(
        inflated_of(&container, &parts[0], 1024, &limits).unwrap(),
        1025,
        "a deflated part counts at most `remaining + 1` bytes"
    );
    assert_eq!(
        inflated_of(&container, &parts[0], 0, &limits).unwrap(),
        1,
        "a spent budget still proves the breach with one byte"
    );
    assert_eq!(
        inflated_of(&container, &parts[0], content.len() as u64 + 7, &limits).unwrap(),
        content.len() as u64,
        "a budget the part fits in returns the part's own size"
    );
    let stored = zip_container(&[("word/document.xml", 0, &content, None)]);
    let parts = zip_parts(&stored, usize::MAX).unwrap().unwrap();
    assert_eq!(
        inflated_of(&stored, &parts[0], 0, &limits).unwrap(),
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
fn oxide_audit_admits_the_exact_entry_and_byte_boundaries() {
    // Exact boundaries are admitted: a container of exactly the entry cap, a
    // part of exactly the per-part ceiling, and parts summing to exactly the
    // total ceiling. One past each is refused. Fixture-scale dials keep the
    // arithmetic honest without gigabytes of fixture.
    let body = b"<w:t>quarterly</w:t>";
    let entries = [
        ("word/document.xml", 0, body.as_slice(), None),
        ("word/header1.xml", 0, body.as_slice(), None),
    ];
    let container = zip_container(&entries);
    let at_cap = limits_with(|limits| limits.max_entries = 2);
    assert!(audit_container_with_limits(&container, &at_cap).is_ok());
    let over_cap = limits_with(|limits| limits.max_entries = 1);
    let Err(ZipAuditError::TooManyEntries { entries, ceiling }) =
        audit_container_with_limits(&container, &over_cap)
    else {
        panic!("an entry count past the cap must be refused");
    };
    assert_eq!((entries, ceiling), (2, 1));

    let declare = body.len() as u64;
    let exact = limits_with(|limits| {
        limits.max_part_bytes = declare;
        limits.max_total_bytes = declare * 2;
    });
    assert!(audit_container_with_limits(&container, &exact).is_ok());
    let one_under = limits_with(|limits| {
        limits.max_part_bytes = declare - 1;
        limits.max_total_bytes = declare * 2;
    });
    assert!(matches!(
        audit_container_with_limits(&container, &one_under),
        Err(ZipAuditError::DeclaredPart { .. })
    ));
    let total_under = limits_with(|limits| {
        limits.max_part_bytes = declare;
        limits.max_total_bytes = declare * 2 - 1;
    });
    assert!(matches!(
        audit_container_with_limits(&container, &total_under),
        Err(ZipAuditError::DeclaredTotal { .. })
    ));
}

#[test]
fn oxide_audit_stops_a_repetitive_part_at_the_ratio_floor() {
    // The floor is a byte count, not a ratio: a part of exactly the floor is
    // exempt from the ratio heuristic (deflated zeros sit far above 1,000x),
    // and one byte past it is refused on the ratio alone. The declarations
    // here lie at the floor, so only the actual pass can catch the second.
    let floor = 16 * 1024 * 1024;
    let zeros = vec![0u8; floor];
    let container = zip_container(&[("word/document.xml", 8, &zeros, None)]);
    assert!(audit_oxide_container(&container).is_ok());

    let past = vec![0u8; floor + 1];
    let lying = assemble(&[Entry {
        declare: Some(floor as u64),
        ..Entry::honest("word/document.xml", &past, 8)
    }]);
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&lying) else {
        panic!("a part past the ratio floor must be refused");
    };
    assert!(what.contains("inflation ratio"), "{what}");
    assert!(what.contains("word/document.xml"), "{what}");
}

#[test]
fn oxide_audit_admits_the_exact_ratio_multiple_and_refuses_one_below() {
    // The ratio arithmetic at its own boundary: with the limit set to the
    // part's real inflated/compressed multiple the part is admitted, one
    // multiple below it is refused. The limit is derived from the fixture's
    // own compressed size, so the test pins the comparison (strictly greater
    // than), not a particular deflate implementation.
    let zeros = vec![0u8; 100_000];
    let container = zip_container(&[("word/document.xml", 8, &zeros, None)]);
    let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
    let compressed = parts[0].compressed_size;
    let exact = (zeros.len() as u64).div_ceil(compressed);
    assert!(
        exact > 1,
        "the fixture must compress for the ratio to apply"
    );
    let at = limits_with(|limits| {
        limits.max_inflate_ratio = exact;
        limits.inflate_ratio_floor = 1024;
    });
    assert!(audit_container_with_limits(&container, &at).is_ok());
    let below = limits_with(|limits| {
        limits.max_inflate_ratio = exact - 1;
        limits.inflate_ratio_floor = 1024;
    });
    assert!(matches!(
        audit_container_with_limits(&container, &below),
        Err(ZipAuditError::DeclaredRatio { .. })
    ));
}

#[test]
fn oxide_audit_refuses_a_part_past_the_actual_part_ceiling() {
    // A part declaring 1,000 bytes but inflating past the per-part ceiling:
    // the declarations pass, the actual inflate does not. The ceiling here is
    // fixture-scale, and the ratio heuristic is disabled so only the part
    // ceiling can fire.
    let content = vec![0u8; 1536 * 1024];
    let container = assemble(&[Entry {
        declare: Some(1_000),
        ..Entry::honest("word/document.xml", &content, 8)
    }]);
    let limits = limits_with(|limits| {
        limits.max_part_bytes = 1024 * 1024;
        limits.inflate_ratio_floor = u64::MAX;
    });
    let Err(ZipAuditError::InflatedPart {
        part_inflated,
        ceiling,
        ..
    }) = audit_container_with_limits(&container, &limits)
    else {
        panic!("a part inflating past the per-part ceiling must be refused");
    };
    assert_eq!(ceiling, 1024 * 1024);
    assert!(part_inflated > ceiling, "{part_inflated} within {ceiling}");
}

#[test]
fn oxide_audit_refuses_a_local_header_that_disagrees_with_the_directory() {
    // The local/central smuggling family: a directory record naming one part
    // over a local header naming another, over a local header that names a
    // different compression method, and over a local header that flips the
    // encryption bit. Each is refused before any inflate.
    let body = b"<w:document/>";
    for (label, entry, expected) in [
        (
            "a local header naming another part",
            Entry {
                local_name: Some("word/other.xml"),
                ..Entry::honest("word/document.xml", body, 0)
            },
            "file name",
        ),
        (
            "a local header naming another method",
            Entry {
                local_method: Some(8),
                ..Entry::honest("word/document.xml", body, 0)
            },
            "compression method",
        ),
        (
            "a local header flipping the encryption bit",
            Entry {
                local_flags: 1,
                ..Entry::honest("word/document.xml", body, 0)
            },
            "encryption flag",
        ),
    ] {
        let container = assemble(&[entry]);
        let Err(DocumentError::Convert(what)) = audit_oxide_container(&container) else {
            panic!("{label} must be refused");
        };
        assert!(
            what.contains("disagrees with the central directory"),
            "{label}: {what}"
        );
        assert!(what.contains(expected), "{label}: {what}");
    }

    // Strong encryption is refused even when both records agree on it.
    let strong = assemble(&[Entry {
        flags: 0x41,
        local_flags: 0x41,
        ..Entry::honest("word/document.xml", body, 0)
    }]);
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&strong) else {
        panic!("a strongly encrypted part must be refused");
    };
    assert!(what.contains("strong encryption"), "{what}");
}

#[test]
fn oxide_audit_refuses_a_span_past_the_end_of_the_container() {
    // The directory declares 4 KiB compressed for a 13-byte part: the reader
    // would take a stream that is not all there, so the audit refuses it as
    // truncated rather than clamping the span and passing.
    let container = assemble(&[Entry {
        declare_compressed: Some(4096),
        ..Entry::honest("word/document.xml", b"<w:document/>", 0)
    }]);
    let Err(DocumentError::Convert(what)) = audit_oxide_container(&container) else {
        panic!("a span past the end of the container must be refused");
    };
    assert!(what.contains("not all there"), "{what}");
}

#[test]
fn oxide_audit_admits_a_streaming_writer_container() {
    // The streaming shape real writers emit (general-purpose bit 3 set, local
    // CRC and sizes left zero, the directory carrying the truth): nothing the
    // audit checks may depend on those local fields.
    let container = assemble(&[Entry {
        streaming: true,
        ..Entry::honest("word/document.xml", b"<w:document>hello</w:document>", 8)
    }]);
    assert!(audit_oxide_container(&container).is_ok());
}

#[test]
fn oxide_audit_admits_a_part_with_trailing_deflate_padding() {
    // A deflated part whose declared compressed span is wider than its
    // deflate stream (trailing padding after the end-of-stream marker): the
    // decoder stops at the marker, the count is the part's real size, and the
    // container is admitted.
    let body = b"<w:document>hello</w:document>";
    let stream = deflate(body);
    let container = assemble(&[Entry {
        declare_compressed: Some((stream.len() + 32) as u64),
        ..Entry::honest("word/document.xml", body, 8)
    }]);
    let padded = pad_before_directory(&container, &[0u8; 32]);
    assert!(audit_oxide_container(&padded).is_ok());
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
    let parts = zip_parts(&duplicated, usize::MAX).unwrap().unwrap();
    assert_eq!(parts.len(), entries.len());

    // The same records reached under two prepend deltas are distinct audit
    // entries because their rebased local-header offsets differ. The union,
    // not only each candidate, must enforce the entry ceiling.
    let mut additive = base_zip.clone();
    additive.extend_from_slice(&ZIP_EOCD_SIG);
    additive.extend_from_slice(&0u16.to_le_bytes());
    additive.extend_from_slice(&0u16.to_le_bytes());
    additive.extend_from_slice(&records.to_le_bytes());
    additive.extend_from_slice(&records.to_le_bytes());
    additive.extend_from_slice(&0u32.to_le_bytes());
    additive.extend_from_slice(&(cd_offset as u32 - 1).to_le_bytes());
    additive.extend_from_slice(&0u16.to_le_bytes());
    match zip_parts(&additive, entries.len()) {
        Err(ZipAuditError::TooManyEntries {
            entries: found,
            ceiling,
        }) => {
            assert_eq!(found, entries.len() as u64 + 1);
            assert_eq!(ceiling, entries.len());
        }
        Err(other) => panic!("expected the union entry cap, got {other:?}"),
        Ok(_) => panic!("the deduplicated union grew past its entry cap"),
    }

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
    match zip_parts(&hostile, usize::MAX) {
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

#[test]
fn anydoc_audit_rejects_cfb_prefixed_zip_while_legacy_xls_with_stray_eocd_converts() {
    // A valid CFB container (`LEGACY_DOC`) prepended to a DOCX container with a
    // 130 MiB declared part clears `msg_impl::check_ole_directory`, so only the
    // anydoc ZIP audit can stop it before `anydoc` opens the appended archive
    // with `zip::ZipArchive`. Both `Backend::Auto` and `Backend::Anydoc` must
    // refuse it identically to the bare container.
    let bomb = zip_container(&[
        ("[Content_Types].xml", 0, b"<Types/>", None),
        (
            "word/document.xml",
            0,
            b"<w:document/>",
            Some(130 * 1024 * 1024),
        ),
    ]);
    let mut prefixed = LEGACY_DOC.to_vec();
    prefixed.extend_from_slice(&bomb);
    assert!(msg_impl::check_ole_directory(&prefixed).is_ok());
    for backend in [Backend::Auto, Backend::Anydoc] {
        let Err(DocumentError::Convert(what)) = to_markdown(
            prefixed.clone(),
            Some("bomb.docx"),
            Some("docx"),
            backend,
            None,
        ) else {
            panic!("a CFB-prefixed ZIP bomb must be refused on {backend:?}");
        };
        assert!(what.contains("max_entry_bytes"), "{backend:?}: {what}");
        assert!(what.contains("word/document.xml"), "{backend:?}: {what}");
    }

    // Genuine legacy .xls (even with stray PK\x05\x06 bytes appended) routes to
    // anydoc's BIFF/CFB reader and converts cleanly rather than tripping the
    // ZIP container audit.
    let mut xls_with_stray_eocd = LEGACY_XLS.to_vec();
    xls_with_stray_eocd.extend_from_slice(&ZIP_EOCD_SIG);
    xls_with_stray_eocd.extend_from_slice(&[0u8; 18]);
    for backend in [Backend::Auto, Backend::Anydoc] {
        let converted = to_markdown(
            xls_with_stray_eocd.clone(),
            Some("legacy.xls"),
            Some("xls"),
            backend,
            None,
        )
        .expect("genuine legacy .xls with stray EOCD bytes must convert cleanly");
        assert_eq!(converted.format, "xls");
    }
}

/// Build a valid ZIP64 archive (EOCD64 record, EOCD64 locator, sentinel EOCD32)
/// over honest stored/deflated entries so the differential oracle exercises the
/// ZIP64 directory ladder alongside zip32, prepended, and streaming fixtures.
fn assemble_zip64(entries: &[Entry<'_>]) -> Vec<u8> {
    let base = assemble(entries);
    let eocd32_pos = base.len() - 22;
    let cd_size = u32::from_le_bytes(base[eocd32_pos + 12..eocd32_pos + 16].try_into().unwrap());
    let cd_offset = u32::from_le_bytes(base[eocd32_pos + 16..eocd32_pos + 20].try_into().unwrap());
    let count = entries.len() as u64;
    let mut out = base[..eocd32_pos].to_vec();
    let eocd64_pos = out.len() as u64;
    out.extend_from_slice(&ZIP64_EOCD_SIG);
    out.extend_from_slice(&44u64.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&45u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&count.to_le_bytes());
    out.extend_from_slice(&u64::from(cd_size).to_le_bytes());
    out.extend_from_slice(&u64::from(cd_offset).to_le_bytes());
    out.extend_from_slice(&ZIP64_LOCATOR_SIG);
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&eocd64_pos.to_le_bytes());
    out.extend_from_slice(&1u32.to_le_bytes());
    out.extend_from_slice(&ZIP_EOCD_SIG);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u16::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&u32::MAX.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes());
    out
}

#[test]
fn zip_audit_directory_resolution_matches_zip_archive_oracle() {
    let sample_entries = [
        Entry::honest("[Content_Types].xml", b"<Types/>", 0),
        Entry::honest(
            "word/document.xml",
            b"<w:document>alpha beta gamma</w:document>",
            8,
        ),
    ];
    let valid = assemble(&sample_entries);
    let mut prepended = b"#!/bin/sh\nprepend-prefix-bytes\n".to_vec();
    prepended.extend_from_slice(&valid);
    let streaming = assemble(&[
        Entry {
            streaming: true,
            ..Entry::honest("[Content_Types].xml", b"<Types/>", 0)
        },
        Entry {
            streaming: true,
            ..Entry::honest("word/document.xml", b"<w:document>streamed</w:document>", 8)
        },
    ]);
    let zip64 = assemble_zip64(&sample_entries);

    for (label, bytes) in [
        ("valid", valid),
        ("prepended", prepended),
        ("streaming bit-3", streaming),
        ("zip64", zip64),
    ] {
        let mut archive = ::zip::ZipArchive::new(std::io::Cursor::new(bytes.as_slice()))
            .unwrap_or_else(|err| panic!("{label}: zip::ZipArchive failed: {err}"));
        let parts = zip_parts(&bytes, ZipAuditLimits::DEFAULT.max_entries)
            .unwrap_or_else(|err| panic!("{label}: zip_parts failed: {err:?}"))
            .expect("valid archive resolves a directory");
        assert_eq!(parts.len(), archive.len(), "{label}: entry count");
        for (idx, part) in parts.iter().enumerate() {
            let entry = archive
                .by_index(idx)
                .unwrap_or_else(|err| panic!("{label}[{idx}]: by_index failed: {err}"));
            let local = local_header(&bytes, part)
                .unwrap_or_else(|err| panic!("{label}[{idx}]: local_header failed: {err:?}"));
            assert_eq!(
                part.name.as_ref(),
                entry.name_raw(),
                "{label}[{idx}]: name_raw"
            );
            let expected_method = match entry.compression() {
                ::zip::CompressionMethod::Stored => 0,
                ::zip::CompressionMethod::Deflated => 8,
                other => panic!("{label}[{idx}]: unexpected compression {other:?}"),
            };
            assert_eq!(part.method, expected_method, "{label}[{idx}]: compression");
            assert_eq!(part.uncompressed_size, entry.size(), "{label}[{idx}]: size");
            assert_eq!(
                part.compressed_size,
                entry.compressed_size(),
                "{label}[{idx}]: compressed_size"
            );
            assert_eq!(
                part.header_start,
                entry.header_start(),
                "{label}[{idx}]: header_start"
            );
            assert_eq!(part.crc32, entry.crc32(), "{label}[{idx}]: crc32");
            assert_eq!(
                Some(local.data_start as u64),
                entry.data_start(),
                "{label}[{idx}]: data_start"
            );
        }
    }
}

#[test]
fn checked_selected_part_reads_match_zip_archive_and_enforce_integrity() {
    let stored_body = b"stored payload bytes";
    let deflated_body = b"<w:t>deflated payload bytes</w:t>".repeat(8);
    let bytes = assemble(&[
        Entry::honest("stored.bin", stored_body, 0),
        Entry::honest("deflated.xml", &deflated_body, 8),
    ]);
    let parts = zip_parts(&bytes, ZipAuditLimits::DEFAULT.max_entries)
        .unwrap()
        .expect("valid directory");

    let mut archive =
        ::zip::ZipArchive::new(std::io::Cursor::new(bytes.as_slice())).expect("zip oracle opens");
    for (idx, part) in parts.iter().enumerate() {
        use std::io::Read as _;
        let mut oracle = Vec::new();
        archive
            .by_index(idx)
            .expect("oracle entry")
            .read_to_end(&mut oracle)
            .expect("oracle read");
        let memory =
            read_zip_part_bounded_checked(&bytes, part, oracle.len(), &ZipAuditLimits::DEFAULT)
                .unwrap_or_else(|err| panic!("part {idx}: {err}", err = err.reason));
        assert_eq!(memory.produced as usize, oracle.len());
        let CheckedPartOutcome::Complete(complete) = memory.outcome else {
            panic!("part {idx}: checked memory read should complete at its exact cap");
        };
        assert_eq!(complete, oracle, "part {idx}: memory bytes match oracle");

        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let seekable = read_zip_part_from_seekable_checked(
            &mut cursor,
            bytes.len() as u64,
            part,
            oracle.len(),
            &ZipAuditLimits::DEFAULT,
        )
        .unwrap_or_else(|err| panic!("part {idx}: {err}", err = err.reason));
        assert_eq!(seekable.produced as usize, oracle.len());
        let CheckedPartOutcome::Complete(complete) = seekable.outcome else {
            panic!("part {idx}: checked seekable read should complete at its exact cap");
        };
        assert_eq!(complete, oracle, "part {idx}: seekable bytes match oracle");

        let cap = oracle.len() - 1;
        let over = read_zip_part_bounded_checked(&bytes, part, cap, &ZipAuditLimits::DEFAULT)
            .unwrap_or_else(|err| panic!("part {idx}: {err}", err = err.reason));
        assert_eq!(over.produced as usize, cap + 1);
        let CheckedPartOutcome::ExceedsCap { stored_span_len } = over.outcome else {
            panic!("part {idx}: one byte under the cap must exceed it");
        };
        assert_eq!(
            stored_span_len,
            (part.method == 0).then_some(oracle.len() as u64),
            "part {idx}: stored spans report their verified length"
        );
        let mut cursor = std::io::Cursor::new(bytes.as_slice());
        let over = read_zip_part_from_seekable_checked(
            &mut cursor,
            bytes.len() as u64,
            part,
            cap,
            &ZipAuditLimits::DEFAULT,
        )
        .unwrap_or_else(|err| panic!("part {idx}: {err}", err = err.reason));
        assert_eq!(over.produced as usize, cap + 1);
        assert!(matches!(
            over.outcome,
            CheckedPartOutcome::ExceedsCap { .. }
        ));
    }

    // A central CRC mismatch is a checked-read failure while legacy readers
    // keep their compatibility semantics (they never verified CRC).
    let mut bad_crc = assemble(&[Entry::honest("word/document.xml", b"<w:document/>", 0)]);
    let central = bad_crc
        .windows(4)
        .position(|window| window == ZIP_CENTRAL_SIG)
        .expect("central directory present");
    bad_crc[central + 16] ^= 0xFF;
    let parts = zip_parts(&bad_crc, usize::MAX).unwrap().unwrap();
    for checked in [
        read_zip_part_bounded_checked(&bad_crc, &parts[0], 1024, &ZipAuditLimits::DEFAULT).err(),
        read_zip_part_from_seekable_checked(
            &mut std::io::Cursor::new(bad_crc.as_slice()),
            bad_crc.len() as u64,
            &parts[0],
            1024,
            &ZipAuditLimits::DEFAULT,
        )
        .err(),
    ] {
        let err = checked.expect("CRC mismatch must fail the checked reader");
        assert!(
            matches!(err.reason, CheckedPartErrorReason::CrcMismatch { .. }),
            "{err:?}"
        );
        assert_eq!(err.produced, b"<w:document/>".len() as u64);
    }
    assert!(matches!(
        read_zip_part_bounded(&bad_crc, &parts[0], 1024),
        BoundedPart::Ok(_)
    ));

    // Local/central disagreement, unsupported compression, and encryption are
    // all refused by both checked readers before any payload is produced.
    let mismatch = assemble(&[Entry {
        local_name: Some("word/other.xml"),
        ..Entry::honest("word/document.xml", b"<w:document/>", 0)
    }]);
    let unsupported = assemble(&[Entry::honest("word/document.xml", b"x", 99)]);
    let encrypted = assemble(&[Entry {
        flags: 1,
        local_flags: 1,
        ..Entry::honest("word/document.xml", b"<w:document/>", 0)
    }]);
    for (label, container, expected) in [
        ("local/central mismatch", &mismatch, "local"),
        ("unsupported method", &unsupported, "compression method"),
        ("encrypted part", &encrypted, "encrypted"),
    ] {
        let parts = zip_parts(container, usize::MAX).unwrap().unwrap();
        let memory =
            read_zip_part_bounded_checked(container, &parts[0], 1024, &ZipAuditLimits::DEFAULT)
                .err()
                .unwrap_or_else(|| panic!("{label}: memory checked read must refuse"));
        let seekable = read_zip_part_from_seekable_checked(
            &mut std::io::Cursor::new(container.as_slice()),
            container.len() as u64,
            &parts[0],
            1024,
            &ZipAuditLimits::DEFAULT,
        )
        .err()
        .unwrap_or_else(|| panic!("{label}: seekable checked read must refuse"));
        for err in [memory, seekable] {
            assert!(
                err.reason.to_string().contains(expected),
                "{label}: {}",
                err.reason
            );
            assert_eq!(err.produced, 0, "{label}");
        }
        assert!(matches!(
            read_zip_part_bounded(container, &parts[0], 1024),
            BoundedPart::Unreadable
        ));
    }

    // A deflated part inflating far past the 1,000x / 16 MiB ratio guard fails
    // closed in both checked readers.
    let bomb_body = vec![0u8; 16 * 1024 * 1024 + 4096];
    let bomb = assemble(&[Entry::honest("word/document.xml", &bomb_body, 8)]);
    let parts = zip_parts(&bomb, usize::MAX).unwrap().unwrap();
    for err in [
        read_zip_part_bounded_checked(&bomb, &parts[0], 64 * 1024 * 1024, &ZipAuditLimits::DEFAULT)
            .expect_err("memory ratio guard"),
        read_zip_part_from_seekable_checked(
            &mut std::io::Cursor::new(bomb.as_slice()),
            bomb.len() as u64,
            &parts[0],
            64 * 1024 * 1024,
            &ZipAuditLimits::DEFAULT,
        )
        .expect_err("seekable ratio guard"),
    ] {
        assert!(
            matches!(
                err.reason,
                CheckedPartErrorReason::Zip(ZipAuditError::InflatedRatio { .. })
            ),
            "{err:?}"
        );
        assert!(err.produced > 16 * 1024 * 1024);
    }
}

#[test]
fn deflate_error_accounting_includes_output_before_a_malformed_block() {
    // A non-final stored block emits `hello`, then a reserved block type makes
    // the same decoder call fail after producing those bytes.
    let mut stream = vec![0x00, 5, 0, 0xfa, 0xff];
    stream.extend_from_slice(b"hello");
    stream.push(0x07);
    let mut container = assemble(&[Entry::honest("word/document.xml", &stream, 0)]);
    container[8..10].copy_from_slice(&8u16.to_le_bytes());
    let central = container
        .windows(4)
        .position(|window| window == ZIP_CENTRAL_SIG)
        .expect("central directory present");
    container[central + 10..central + 12].copy_from_slice(&8u16.to_le_bytes());
    let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
    assert_eq!(
        inflated_of(&container, &parts[0], u64::MAX, &ZipAuditLimits::DEFAULT).unwrap(),
        5,
        "the audit must count bytes emitted before the deflate error"
    );
    let tight = limits_with(|limits| limits.max_part_bytes = 4);
    assert!(
        matches!(
            inflated_of(&container, &parts[0], u64::MAX, &tight),
            Err(ZipAuditError::InflatedPart {
                part_inflated: 5,
                ..
            })
        ),
        "bytes emitted in the failing read must still meet the per-part guard"
    );

    for result in [
        read_zip_part_bounded_checked(&container, &parts[0], 1024, &ZipAuditLimits::DEFAULT),
        read_zip_part_from_seekable_checked(
            &mut std::io::Cursor::new(container.as_slice()),
            container.len() as u64,
            &parts[0],
            1024,
            &ZipAuditLimits::DEFAULT,
        ),
    ] {
        let err = result.expect_err("the reserved deflate block must fail");
        assert!(
            matches!(err.reason, CheckedPartErrorReason::MalformedDeflate { .. }),
            "{err:?}"
        );
        assert_eq!(err.produced, 5, "the decoder produced `hello` first");
    }
}

#[test]
fn checked_selected_part_reads_reject_every_truncated_deflate_prefix() {
    let body = b"a complete deflate stream whose final block must be present";
    let stream = deflate(body);
    for end in 0..stream.len() {
        let container = assemble(&[Entry {
            declare_compressed: Some(end as u64),
            ..Entry::honest("word/document.xml", body, 8)
        }]);
        let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
        let memory =
            read_zip_part_bounded_checked(&container, &parts[0], 1024, &ZipAuditLimits::DEFAULT);
        assert!(
            matches!(
                memory,
                Err(CheckedPartError {
                    reason: CheckedPartErrorReason::MalformedDeflate { .. },
                    ..
                })
            ),
            "memory reader accepted a {end}-byte prefix of the {}-byte stream",
            stream.len()
        );
        let seekable = read_zip_part_from_seekable_checked(
            &mut std::io::Cursor::new(container.as_slice()),
            container.len() as u64,
            &parts[0],
            1024,
            &ZipAuditLimits::DEFAULT,
        );
        assert!(
            matches!(
                seekable,
                Err(CheckedPartError {
                    reason: CheckedPartErrorReason::MalformedDeflate { .. },
                    ..
                })
            ),
            "seekable reader accepted a {end}-byte prefix of the {}-byte stream",
            stream.len()
        );
    }
}

#[test]
fn bounded_and_checked_readers_refuse_a_past_eof_span_before_cap_checks() {
    let stored_body = b"stored body wider than the cap and past the declared end";
    let deflated_body = b"deflated body wider than the cap and past the declared end";
    let past_eof = 1_000_000u64;
    let cap = 8;
    for (label, container) in [
        (
            "stored",
            assemble(&[Entry {
                declare_compressed: Some(past_eof),
                ..Entry::honest("word/document.xml", stored_body, 0)
            }]),
        ),
        (
            "deflated",
            assemble(&[Entry {
                declare_compressed: Some(past_eof),
                ..Entry::honest("word/document.xml", deflated_body, 8)
            }]),
        ),
    ] {
        let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
        assert!(
            parts[0].compressed_size > cap as u64,
            "{label}: fixture span must exceed the cap"
        );
        assert!(
            matches!(
                read_zip_part_bounded(&container, &parts[0], cap),
                BoundedPart::Unreadable
            ),
            "{label}: memory bounded reader must refuse a span past EOF"
        );
        let mut cursor = std::io::Cursor::new(container.as_slice());
        assert!(
            matches!(
                read_zip_part_from_seekable(&mut cursor, container.len() as u64, &parts[0], cap),
                BoundedPart::Unreadable
            ),
            "{label}: seekable bounded reader must refuse a span past EOF"
        );
        let memory =
            read_zip_part_bounded_checked(&container, &parts[0], cap, &ZipAuditLimits::DEFAULT)
                .err()
                .unwrap_or_else(|| panic!("{label}: memory checked reader must refuse"));
        let seekable = read_zip_part_from_seekable_checked(
            &mut std::io::Cursor::new(container.as_slice()),
            container.len() as u64,
            &parts[0],
            cap,
            &ZipAuditLimits::DEFAULT,
        )
        .err()
        .unwrap_or_else(|| panic!("{label}: seekable checked reader must refuse"));
        for err in [memory, seekable] {
            assert!(
                matches!(
                    err.reason,
                    CheckedPartErrorReason::Zip(ZipAuditError::TruncatedPart { .. })
                ),
                "{label}: {err:?}"
            );
            assert_eq!(err.produced, 0, "{label}");
        }
    }
}

struct FailingFrom {
    inner: std::io::Cursor<Vec<u8>>,
    from: u64,
    kind: Option<std::io::ErrorKind>,
}
impl std::io::Read for FailingFrom {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.inner.position() >= self.from {
            return match self.kind {
                Some(kind) => Err(std::io::Error::new(kind, "source read failed")),
                None => Ok(0),
            };
        }
        self.inner.read(buf)
    }
}
impl std::io::Seek for FailingFrom {
    fn seek(&mut self, pos: std::io::SeekFrom) -> std::io::Result<u64> {
        self.inner.seek(pos)
    }
}

#[test]
fn seekable_bounded_stored_oversize_preserves_environmental_io() {
    let container = assemble(&[Entry::honest(
        "word/document.xml",
        b"stored body wider than the cap",
        0,
    )]);
    let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
    let cap = 8;
    assert!(parts[0].compressed_size > cap as u64);
    assert!(matches!(
        read_zip_part_from_seekable(
            &mut std::io::Cursor::new(container.as_slice()),
            container.len() as u64,
            &parts[0],
            cap,
        ),
        BoundedPart::ExceedsCap
    ));

    let data_start = local_header(&container, &parts[0]).unwrap().data_start as u64;
    let mut shrunk = FailingFrom {
        inner: std::io::Cursor::new(container.clone()),
        from: data_start,
        kind: None,
    };
    let BoundedPart::Io(err) =
        read_zip_part_from_seekable(&mut shrunk, container.len() as u64, &parts[0], cap)
    else {
        panic!("an oversize stored part must still report a payload short read as I/O");
    };
    assert_eq!(err.kind(), std::io::ErrorKind::UnexpectedEof);
}

#[test]
fn checked_readers_enforce_caller_supplied_inflate_limits_identically() {
    let body = vec![b'a'; 64 * 1024];
    let container = assemble(&[Entry::honest("word/document.xml", &body, 8)]);
    let parts = zip_parts(&container, usize::MAX).unwrap().unwrap();
    let cap = body.len();

    let read_both = |limits: &ZipAuditLimits, cap: usize| {
        let memory = read_zip_part_bounded_checked(&container, &parts[0], cap, limits);
        let mut cursor = std::io::Cursor::new(container.as_slice());
        let seekable = read_zip_part_from_seekable_checked(
            &mut cursor,
            container.len() as u64,
            &parts[0],
            cap,
            limits,
        );
        (memory, seekable)
    };

    for (label, limits) in [
        ("default", ZipAuditLimits::DEFAULT),
        (
            "high floor exempts the part",
            limits_with(|limits| {
                limits.max_inflate_ratio = 1;
                limits.inflate_ratio_floor = u64::MAX;
            }),
        ),
        (
            "high ratio bound admits the part",
            limits_with(|limits| {
                limits.max_inflate_ratio = u64::MAX;
                limits.inflate_ratio_floor = 64;
            }),
        ),
    ] {
        let (memory, seekable) = read_both(&limits, cap);
        for read in [memory, seekable] {
            let read = read.unwrap_or_else(|err| panic!("{label}: {err:?}"));
            assert_eq!(read.produced, body.len() as u64, "{label}");
            let CheckedPartOutcome::Complete(out) = read.outcome else {
                panic!("{label}: expected a complete read at the exact cap");
            };
            assert_eq!(out, body, "{label}");
        }
    }

    let tight = limits_with(|limits| {
        limits.max_inflate_ratio = 1;
        limits.inflate_ratio_floor = 1024;
    });
    let (memory, seekable) = read_both(&tight, cap);
    let memory = memory.expect_err("tight custom limits must refuse the memory read");
    let seekable = seekable.expect_err("tight custom limits must refuse the seekable read");
    let ratio_fields = |err: &CheckedPartError| match &err.reason {
        CheckedPartErrorReason::Zip(ZipAuditError::InflatedRatio {
            inflated, consumed, ..
        }) => (*inflated, *consumed),
        other => panic!("expected InflatedRatio, got {other:?}"),
    };
    let memory_ratio = ratio_fields(&memory);
    let seekable_ratio = ratio_fields(&seekable);
    assert!(memory_ratio.0 > 1024, "{memory_ratio:?}");
    assert_eq!(memory.produced, seekable.produced);
    assert_eq!(memory_ratio, seekable_ratio);
}

#[test]
fn seekable_checked_read_keeps_environmental_io_distinct() {
    let body = b"deflated payload bytes read through the seekable source";
    let stream = deflate(body);
    let deflated = assemble(&[Entry::honest("word/document.xml", body, 8)]);
    let parts = zip_parts(&deflated, usize::MAX).unwrap().unwrap();
    let data_start = local_header(&deflated, &parts[0]).unwrap().data_start as u64;

    for (label, from, expected_kind) in [
        ("header read failure", 0, std::io::ErrorKind::BrokenPipe),
        (
            "payload read failure",
            data_start,
            std::io::ErrorKind::BrokenPipe,
        ),
    ] {
        let mut source = FailingFrom {
            inner: std::io::Cursor::new(deflated.clone()),
            from,
            kind: Some(expected_kind),
        };
        let err = read_zip_part_from_seekable_checked(
            &mut source,
            deflated.len() as u64,
            &parts[0],
            1024,
            &ZipAuditLimits::DEFAULT,
        )
        .expect_err(label);
        match err {
            CheckedPartError {
                reason: CheckedPartErrorReason::Io(io_err),
                produced,
            } => {
                assert_eq!(io_err.kind(), expected_kind, "{label}");
                assert_eq!(produced, 0, "{label}");
            }
            other => panic!("{label}: expected Io, got {other:?}"),
        }
    }

    let stored = assemble(&[Entry::honest("word/document.xml", body, 0)]);
    let stored_parts = zip_parts(&stored, usize::MAX).unwrap().unwrap();
    let stored_start = local_header(&stored, &stored_parts[0]).unwrap().data_start as u64;
    let mut shrunk = FailingFrom {
        inner: std::io::Cursor::new(stored.clone()),
        from: stored_start,
        kind: None,
    };
    let err = read_zip_part_from_seekable_checked(
        &mut shrunk,
        stored.len() as u64,
        &stored_parts[0],
        1024,
        &ZipAuditLimits::DEFAULT,
    )
    .expect_err("a short payload read must fail");
    match err {
        CheckedPartError {
            reason: CheckedPartErrorReason::Io(io_err),
            produced,
        } => {
            assert_eq!(io_err.kind(), std::io::ErrorKind::UnexpectedEof);
            assert_eq!(produced, 0);
        }
        other => panic!("expected Io on a short stored read, got {other:?}"),
    }

    let malformed = assemble(&[Entry {
        declare_compressed: Some(stream.len() as u64 - 1),
        ..Entry::honest("word/document.xml", body, 8)
    }]);
    let malformed_parts = zip_parts(&malformed, usize::MAX).unwrap().unwrap();
    let err = read_zip_part_from_seekable_checked(
        &mut std::io::Cursor::new(malformed.as_slice()),
        malformed.len() as u64,
        &malformed_parts[0],
        1024,
        &ZipAuditLimits::DEFAULT,
    )
    .expect_err("malformed deflate must refuse");
    assert!(
        matches!(err.reason, CheckedPartErrorReason::MalformedDeflate { .. }),
        "{err:?}"
    );

    let truncated = assemble(&[Entry {
        declare_compressed: Some(1_000_000),
        ..Entry::honest("word/document.xml", body, 8)
    }]);
    let truncated_parts = zip_parts(&truncated, usize::MAX).unwrap().unwrap();
    let err = read_zip_part_from_seekable_checked(
        &mut std::io::Cursor::new(truncated.as_slice()),
        truncated.len() as u64,
        &truncated_parts[0],
        1024,
        &ZipAuditLimits::DEFAULT,
    )
    .expect_err("a declared span past EOF must refuse");
    assert!(
        matches!(
            err.reason,
            CheckedPartErrorReason::Zip(ZipAuditError::TruncatedPart { .. })
        ),
        "{err:?}"
    );
}
