//! The end-of-directory resolver: the indexed answer must equal the pre-index
//! reference on every synthetic and real shape it is driven with, and every
//! budget it can exhaust fails closed.

use super::retained_allocation::measure_retained;
use super::*;

// --- the end-of-directory resolver: the indexed answer must equal the
// pre-index answer, candidate for candidate -------------------------

/// A zip32 end record with every field a fixture wants to vary, so a
/// shape can be pinned by the field it exercises rather than by
/// byte-patching a writer's output.
fn zip32_end_record(
    disk: u16,
    cd_disk: u16,
    on_this_disk: u16,
    total: u16,
    cd_size: u32,
    cd_offset: u32,
) -> Vec<u8> {
    let mut out = ZIP_EOCD_SIG.to_vec();
    out.extend(disk.to_le_bytes());
    out.extend(cd_disk.to_le_bytes());
    out.extend(on_this_disk.to_le_bytes());
    out.extend(total.to_le_bytes());
    out.extend(cd_size.to_le_bytes());
    out.extend(cd_offset.to_le_bytes());
    out.extend(0u16.to_le_bytes()); // comment length
    out
}

/// The zip32 end record that puts a candidate on the zip64 ladder: all
/// three sentinel fields set, honest disks and counts.
fn sentinel_zip32_end_record() -> Vec<u8> {
    zip32_end_record(0, 0, u16::MAX, u16::MAX, u32::MAX, u32::MAX)
}

/// A zip64 end record's fields at their fixed 56-byte width (the size
/// field names the bytes after itself, so 44 is the minimal honest
/// record).
#[derive(Clone, Copy)]
struct Zip64Record {
    size: u64,
    disk: u32,
    disk_with: u32,
    on_this_disk: u64,
    count: u64,
    cd_size: u64,
    cd_offset: u64,
}

impl Zip64Record {
    fn honest(count: u64) -> Self {
        Self {
            size: 44,
            disk: 0,
            disk_with: 0,
            on_this_disk: count,
            count,
            cd_size: 0,
            cd_offset: 0,
        }
    }

    fn encode(self) -> Vec<u8> {
        let mut out = ZIP64_EOCD_SIG.to_vec();
        out.extend(self.size.to_le_bytes());
        out.extend(45u16.to_le_bytes()); // version made by
        out.extend(45u16.to_le_bytes()); // version needed
        out.extend(self.disk.to_le_bytes());
        out.extend(self.disk_with.to_le_bytes());
        out.extend(self.on_this_disk.to_le_bytes());
        out.extend(self.count.to_le_bytes());
        out.extend(self.cd_size.to_le_bytes());
        out.extend(self.cd_offset.to_le_bytes());
        out
    }
}

/// The 20-byte zip64 locator: the directory's disk, the offset the
/// record is declared at, and the disk count.
fn zip64_locator(disk: u32, record: u64, disks: u32) -> Vec<u8> {
    let mut out = ZIP64_LOCATOR_SIG.to_vec();
    out.extend(disk.to_le_bytes());
    out.extend(record.to_le_bytes());
    out.extend(disks.to_le_bytes());
    out
}

/// A container whose zip64 footer is laid out by hand: each record is
/// written at its offset in the order given (later writes win, so a
/// fixture can make records overlap the way a hostile writer can), then
/// the locator, then an all-sentinel zip32 end record 20 bytes past it
/// (the locator's only legal position).
fn zip64_layout(
    records: &[(usize, Zip64Record)],
    locator_at: usize,
    (locator_disk, declared_record, disks): (u32, u64, u32),
) -> Vec<u8> {
    let eocd_at = locator_at + 20;
    let end = records
        .iter()
        .map(|&(at, _)| at + 56)
        .chain([eocd_at + 22])
        .max()
        .unwrap_or(eocd_at + 22);
    let mut bytes = vec![b'x'; end];
    for &(at, record) in records {
        bytes[at..at + 56].copy_from_slice(&record.encode());
    }
    bytes[locator_at..locator_at + 20].copy_from_slice(&zip64_locator(
        locator_disk,
        declared_record,
        disks,
    ));
    bytes[eocd_at..eocd_at + 22].copy_from_slice(&sentinel_zip32_end_record());
    bytes
}

/// A real archive with an honest zip64 footer: the zip64 end record
/// directly before its locator, the record's own directory size and
/// offset, and an all-sentinel zip32 end record.
fn zip64_of(parts: &[(&str, &[u8])]) -> Vec<u8> {
    zip64_from_zip32(zip_of(parts), parts.len())
}

fn zip64_from_zip32(zip32: Vec<u8>, count: usize) -> Vec<u8> {
    let body = &zip32[..zip32.len() - 22];
    let cd_offset = body
        .windows(4)
        .position(|window| window == ZIP_CENTRAL_SIG)
        .expect("zip_of writes a central directory");
    let record_at = body.len();
    let count = count as u64;
    let mut out = body.to_vec();
    out.extend(
        Zip64Record {
            size: 44,
            disk: 0,
            disk_with: 0,
            on_this_disk: count,
            count,
            cd_size: (record_at - cd_offset) as u64,
            cd_offset: cd_offset as u64,
        }
        .encode(),
    );
    out.extend(zip64_locator(0, record_at as u64, 1));
    out.extend(sentinel_zip32_end_record());
    out
}

/// A prepended ZIP64 archive whose declared record and directory offsets lie
/// behind the seekable tail window. The total-entries field alone carries the
/// ZIP64 sentinel; the other ZIP32 fields are deliberately not authoritative.
fn large_prepended_zip64(with_later_decoy: bool) -> Vec<u8> {
    let payload = vec![b'x'; 16 * 1024 * 1024];
    let zip32 = zip_container(&[
        ("payload.bin", 0, &payload, None),
        ("word/document.xml", 0, b"<w/>", None),
    ]);
    let mut archive = zip64_from_zip32(zip32, 2);
    let eocd = archive.len() - 22;
    archive[eocd + 8..eocd + 10].copy_from_slice(&2u16.to_le_bytes());
    archive[eocd + 12..eocd + 16].copy_from_slice(&0u32.to_le_bytes());
    archive[eocd + 16..eocd + 20].copy_from_slice(&0u32.to_le_bytes());
    if with_later_decoy {
        let record_at = archive.len() - 98;
        // The real record's extensible tail now includes the decoy. Both
        // records end at the same locator, and the reader takes the first.
        archive[record_at + 4..record_at + 12].copy_from_slice(&100u64.to_le_bytes());
        let decoy = Zip64Record {
            cd_offset: 0,
            ..Zip64Record::honest(2)
        }
        .encode();
        drop(archive.splice(record_at + 56..record_at + 56, decoy));
    }
    let mut prepended = vec![b'p'; 2 * 1024 * 1024];
    prepended.extend(archive);
    prepended
}

fn seekable_part_names(bytes: Vec<u8>) -> Vec<Vec<u8>> {
    let len = bytes.len() as u64;
    let mut reader = std::io::Cursor::new(bytes);
    with_seekable_zip_parts(&mut reader, len, |_, parts| {
        parts
            .iter()
            .map(|part| part.name.to_vec())
            .collect::<Vec<_>>()
    })
    .expect("the bounded directory region resolves")
    .expect("the ZIP64 directory is present")
}

/// The pre-index resolver, kept verbatim as the differential oracle for
/// [`EocdScanIndex`]: the same ladder, but every candidate rescans the
/// buffer for the central signature and the zip64 end record. Only the
/// tests call it; the resolved triple is `(records, base, delta)`.
fn reference_resolve_eocd(bytes: &[u8], pos: usize) -> Option<(u64, u64, u64)> {
    let comment_len = le16(bytes, pos + 20)? as usize;
    let end = pos.checked_add(22)?.checked_add(comment_len)?;
    if end > bytes.len() {
        return None;
    }
    if le16(bytes, pos + 4)? != le16(bytes, pos + 6)? {
        return None;
    }
    let on_this_disk = u64::from(le16(bytes, pos + 8)?);
    let total = u64::from(le16(bytes, pos + 10)?);
    let cd_size = le32(bytes, pos + 12)?;
    let cd_offset = u64::from(le32(bytes, pos + 16)?);
    let zip64_capped =
        total == u64::from(u16::MAX) || cd_size == u32::MAX || cd_offset == u64::from(u32::MAX);
    if zip64_capped && let Some(locator) = read_zip64_locator(bytes, pos) {
        return reference_resolve_zip64(bytes, pos, locator);
    }
    reference_resolve_zip32(bytes, pos, on_this_disk, total, cd_offset)
}

fn reference_resolve_zip32(
    bytes: &[u8],
    pos: usize,
    on_this_disk: u64,
    total: u64,
    cd_offset: u64,
) -> Option<(u64, u64, u64)> {
    if total == 0 {
        if on_this_disk == 0 {
            return Some((0, pos as u64, 0));
        }
        let base = cd_offset.max(pos as u64);
        if base == pos as u64 {
            return None;
        }
        return Some((on_this_disk, base, 0));
    }
    if cd_offset >= pos as u64 {
        return None;
    }
    let base = reference_locate_cd_base(bytes, cd_offset, pos)?;
    Some((
        on_this_disk.max(total),
        base as u64,
        base as u64 - cd_offset,
    ))
}

fn reference_locate_cd_base(bytes: &[u8], cd_offset: u64, limit: usize) -> Option<usize> {
    let stated = usize::try_from(cd_offset).ok()?;
    let stated_end = stated.checked_add(4)?;
    if bytes.get(stated..stated_end)?.starts_with(&ZIP_CENTRAL_SIG) {
        return Some(stated);
    }
    let window = bytes.get(stated..limit)?;
    let mut probe = 0;
    while let Some(hit) = memchr::memchr(0x02, &window[probe..]) {
        let at = probe + hit;
        probe = at + 1;
        let Some(sig) = at.checked_sub(3) else {
            continue;
        };
        if window[sig..=at].starts_with(&ZIP_CENTRAL_SIG) {
            return Some(stated + sig);
        }
    }
    None
}

fn reference_resolve_zip64(
    bytes: &[u8],
    eocd_pos: usize,
    (locator_disk, declared_record, disks): (u32, u64, u32),
) -> Option<(u64, u64, u64)> {
    let locator = eocd_pos.checked_sub(20)?;
    if declared_record >= locator as u64 || disks > 1 {
        return None;
    }
    let start = usize::try_from(declared_record).ok()?;
    let window = bytes.get(start..locator)?;
    let mut probe = 0;
    while let Some(hit) = memchr::memchr(0x06, &window[probe..]) {
        let at = probe + hit;
        probe = at + 1;
        let Some(record) = at.checked_sub(3) else {
            continue;
        };
        if !window[record..=at].starts_with(&ZIP64_EOCD_SIG) {
            continue;
        }
        let record = start + record;
        let delta = record as u64 - declared_record;
        let record_size = le64(bytes, record + 4)?;
        if record_size < 40 {
            continue;
        }
        if record_size.checked_add(12) != Some((locator - record) as u64) {
            continue;
        }
        let tail = record_size.saturating_sub(44) as usize;
        let record_end = record.checked_add(56)?.checked_add(tail)?;
        if record_end > bytes.len() {
            continue;
        }
        let disk = le32(bytes, record + 16)?;
        let disk_with = le32(bytes, record + 20)?;
        if disk_with != locator_disk {
            continue;
        }
        let on_this_disk = le64(bytes, record + 24)?;
        let count = le64(bytes, record + 32)?;
        let cd_offset = le64(bytes, record + 48)?;
        if (record as u64) < count.saturating_mul(46).saturating_add(cd_offset) {
            continue;
        }
        if disk != disk_with || on_this_disk > count {
            return None;
        }
        let base = cd_offset.checked_add(delta)?;
        return Some((count, base, delta));
    }
    None
}

/// Every end-record candidate a production scan visits, in its backward
/// order.
fn eocd_candidates(bytes: &[u8]) -> Vec<usize> {
    let mut candidates = Vec::new();
    let mut probe = bytes.len();
    while let Some(hit) = memchr::memrchr(0x06, &bytes[..probe]) {
        probe = hit;
        if let Some(pos) = hit.checked_sub(3)
            && bytes[pos..=hit].starts_with(&ZIP_EOCD_SIG)
        {
            candidates.push(pos);
        }
    }
    candidates
}

/// Assert one shared index answers every candidate exactly as the
/// pre-index reference does (the shape both production scans use),
/// in both the normal direct-then-indexed path and a forced-indexed pass,
/// returning how many candidates the fixture carried and how many of
/// them resolved.
fn assert_indexed_matches_reference(label: &str, bytes: &[u8]) -> (usize, usize) {
    let candidates = eocd_candidates(bytes);
    let mut normal_index = EocdScanIndex::new(bytes, 0);
    let mut forced_index = EocdScanIndex {
        direct_central_scan_bytes: bytes.len(),
        direct_zip64_scan_bytes: bytes.len(),
        ..EocdScanIndex::new(bytes, 0)
    };
    let mut resolved = 0;
    for &pos in &candidates {
        let expected = reference_resolve_eocd(bytes, pos);
        let normal = resolve_eocd(&mut normal_index, pos)
            .expect("normal index must not exceed budget on test fixture")
            .map(|found| (found.records, found.base, found.delta));
        let forced = resolve_eocd(&mut forced_index, pos)
            .expect("forced index must not exceed budget on test fixture")
            .map(|found| (found.records, found.base, found.delta));
        resolved += usize::from(normal.is_some());
        assert_eq!(
            normal, expected,
            "{label}: candidate at {pos} resolved differently from the pre-index reference (normal)"
        );
        assert_eq!(
            forced, expected,
            "{label}: candidate at {pos} resolved differently from the pre-index reference (forced-indexed)"
        );
    }
    (candidates.len(), resolved)
}

/// The audited parts of an archive, as the fields a resolution decision
/// determines (`name`, `method`, rebased local-header start).
fn audited_parts(bytes: &[u8]) -> Vec<(Vec<u8>, u16, u64)> {
    zip_parts(bytes, usize::MAX)
        .expect("fixture must be auditable")
        .expect("fixture must carry a zip directory")
        .into_iter()
        .map(|part| (part.name.to_vec(), part.method, part.header_start))
        .collect()
}

/// A deterministic xorshift draw (the suite's usual spelling), so the
/// synthetic layouts below are reproduced exactly on every run.
fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    *state
}

/// A value the resolver branches on: zero, the record widths, the zip64
/// sentinels, and a small range, so a synthetic layout lands on
/// interesting field values far more often than uniform noise would.
fn interesting_field(state: &mut u64) -> u64 {
    const VALUES: [u64; 12] = [
        0,
        1,
        4,
        20,
        22,
        40,
        44,
        46,
        56,
        0xFFFF,
        u32::MAX as u64,
        u64::MAX,
    ];
    VALUES[(xorshift(state) % VALUES.len() as u64) as usize]
}

/// One synthetic signature block: a signature and its fixed-width body
/// filled with [`interesting_field`] words, so blocks can be dropped at
/// any offset and deliberately overlap.
fn synthetic_signature_block(state: &mut u64) -> Vec<u8> {
    let (sig, width) = match xorshift(state) % 4 {
        0 => (ZIP_CENTRAL_SIG.as_slice(), 46),
        1 => (ZIP_EOCD_SIG.as_slice(), 22),
        2 => (ZIP64_EOCD_SIG.as_slice(), 56),
        _ => (ZIP64_LOCATOR_SIG.as_slice(), 20),
    };
    let mut out = sig.to_vec();
    while out.len() < width {
        out.extend((interesting_field(state) as u32).to_le_bytes());
    }
    out.truncate(width);
    out
}

/// A synthetic zip64 footer laid out honestly for its own position —
/// record, its locator, the sentinel end record — with exactly one field
/// drawn to a branch-relevant value, so the sweep reaches both the
/// resolving and the rejecting paths at random offsets.
fn synthetic_zip64_footer(at: usize, state: &mut u64) -> Vec<u8> {
    let count = xorshift(state) % 3;
    let mut record = Zip64Record::honest(count);
    match xorshift(state) % 6 {
        0 => record.disk = 1,                 // hard rejection after the disk match
        1 => record.disk_with = 1,            // locator-disk skip
        2 => record.on_this_disk = count + 1, // hard rejection on the counts
        3 => record.size = 40,                // never in a locator's bucket
        4 => record.count = 0,
        _ => {}
    }
    let mut out = record.encode();
    out.extend(zip64_locator(0, at as u64, 1));
    out.extend(sentinel_zip32_end_record());
    out
}

/// A synthetic container of scattered signature blocks at random,
/// sometimes-overlapping offsets: a hostile layout the resolver must
/// answer identically with and without the index.
fn synthetic_eocd_container(seed: u64) -> Vec<u8> {
    let mut state = seed | 1;
    let len = 64 + (xorshift(&mut state) % 512) as usize;
    let mut bytes = vec![b'x'; len];
    for _ in 0..(2 + xorshift(&mut state) % 12) {
        let at = (xorshift(&mut state) as usize) % len;
        let block = if xorshift(&mut state).is_multiple_of(3) {
            synthetic_zip64_footer(at, &mut state)
        } else {
            synthetic_signature_block(&mut state)
        };
        let end = (at + block.len()).min(len);
        bytes[at..end].copy_from_slice(&block[..end - at]);
    }
    bytes
}

#[test]
fn the_indexed_eocd_resolver_matches_the_pre_index_reference_on_every_shape() {
    // The families the resolution ladder distinguishes, each pinned as
    // bytes: a valid zip32 archive, the same archive behind a prepend
    // (the fallback-search shape), a prepend whose junk carries a decoy
    // central signature (the fallback's first hit is garbage), a
    // declared offset no central signature follows (the fallback miss),
    // a multi-disk end record, an honest zip64 footer, false zip64
    // records before the resolving one, a locator-disk skip, a hard
    // rejection with a resolvable record behind it in the same locator
    // bucket, and two candidates naming the same declared record.
    let zip32 = zip_of(&[("a.txt", b"alpha"), ("b.txt", b"beta")]);
    let prepended = [b"#!/bin/sh\nexec java -jar sfx.jar\n".as_slice(), &zip32].concat();
    let mut decoy_prepend = b"junk".to_vec();
    decoy_prepend.extend_from_slice(&ZIP_CENTRAL_SIG);
    decoy_prepend.extend_from_slice(b"\xff\xff\xff\xff");
    decoy_prepend.extend_from_slice(&zip32);

    let mut fallback_miss = b"prefix".to_vec();
    fallback_miss.extend(std::iter::repeat_n(b'x', 32));
    fallback_miss.extend(zip32_end_record(0, 0, 1, 1, 0, 4));
    // A later signature is outside this candidate's search window.
    fallback_miss.extend_from_slice(&ZIP_CENTRAL_SIG);

    let mut multi_disk = zip32.clone();
    let last = multi_disk.len() - 22;
    multi_disk[last..].copy_from_slice(&zip32_end_record(1, 0, 1, 1, 0, 0));

    // Both false records sit before the one that resolves and miss the
    // locator's bucket on their own size.
    let false_records_before_valid = zip64_layout(
        &[
            (0, Zip64Record::honest(1)),
            (300, Zip64Record::honest(1)),
            (344, Zip64Record::honest(1)),
        ],
        400,
        (0, 0, 1),
    );
    let skipped = Zip64Record {
        disk_with: 1,
        ..Zip64Record::honest(1)
    };
    let locator_disk_skip = zip64_layout(&[(300, skipped)], 356, (0, 300, 1));
    let skipped_then_valid = Zip64Record {
        size: 88,
        ..skipped
    };
    let locator_disk_skip_then_valid = zip64_layout(
        &[(300, skipped_then_valid), (344, Zip64Record::honest(1))],
        400,
        (0, 300, 1),
    );

    let mut directory_fit_miss = Zip64Record::honest(6);
    directory_fit_miss.size = 88;
    let directory_fit_miss_then_valid = zip64_layout(
        &[(300, directory_fit_miss), (344, Zip64Record::honest(1))],
        400,
        (0, 300, 1),
    );

    let before_declared_start = zip64_layout(
        &[
            (
                300,
                Zip64Record {
                    size: 88,
                    ..Zip64Record::honest(1)
                },
            ),
            (344, Zip64Record::honest(1)),
        ],
        400,
        (0, 344, 1),
    );

    // The bucket's first record passes the locator's disk check and then
    // rejects the whole candidate on its own disk fields, so the
    // resolvable record behind it is never reached — the one behaviour a
    // pre-filtered index would silently change.
    let mut hard_rejection = Zip64Record::honest(1);
    hard_rejection.size = 88;
    hard_rejection.disk = 1;
    let hard_reject_then_valid = zip64_layout(
        &[(300, hard_rejection), (344, Zip64Record::honest(1))],
        400,
        (0, 300, 1),
    );
    let mut count_rejection = Zip64Record::honest(1);
    count_rejection.size = 88;
    count_rejection.on_this_disk = 2;
    let count_reject_then_valid = zip64_layout(
        &[(300, count_rejection), (344, Zip64Record::honest(1))],
        400,
        (0, 300, 1),
    );

    // Two candidates naming the same declared record offset, each
    // resolving the record its own locator sits after.
    let mut duplicate_locators = vec![b'x'; 100];
    duplicate_locators.extend(Zip64Record::honest(1).encode());
    duplicate_locators.extend(zip64_locator(0, 100, 1));
    duplicate_locators.extend(sentinel_zip32_end_record());
    duplicate_locators.extend([b'x'; 2]);
    duplicate_locators.extend(Zip64Record::honest(1).encode());
    duplicate_locators.extend(zip64_locator(0, 100, 1));
    duplicate_locators.extend(sentinel_zip32_end_record());

    let zip64 = zip64_of(&[("a.txt", b"alpha"), ("b.txt", b"beta")]);

    for (label, bytes, expected) in [
        ("zip32", zip32, (1, 1)),
        ("prepended", prepended, (1, 1)),
        ("decoy_prepend", decoy_prepend, (1, 1)),
        ("fallback_miss", fallback_miss, (1, 0)),
        ("multi_disk", multi_disk, (1, 0)),
        ("zip64", zip64, (1, 1)),
        (
            "false_records_before_valid",
            false_records_before_valid,
            (1, 1),
        ),
        ("locator_disk_skip", locator_disk_skip, (1, 0)),
        (
            "locator_disk_skip_then_valid",
            locator_disk_skip_then_valid,
            (1, 1),
        ),
        (
            "directory_fit_miss_then_valid",
            directory_fit_miss_then_valid,
            (1, 1),
        ),
        ("before_declared_start", before_declared_start, (1, 1)),
        ("hard_reject_then_valid", hard_reject_then_valid, (1, 0)),
        ("count_reject_then_valid", count_reject_then_valid, (1, 0)),
        ("duplicate_locators", duplicate_locators, (2, 2)),
    ] {
        let counts = assert_indexed_matches_reference(label, &bytes);
        assert_eq!(
            counts, expected,
            "{label}: the fixture must carry the candidates its shape claims"
        );
    }
}

#[test]
fn synthetic_eocd_layouts_resolve_identically_with_and_without_the_index() {
    // Deterministic sweep over hostile layouts: every signature kind at
    // random, overlapping offsets with branch-relevant field values, so
    // the index's pre-filters and bucket ordering are compared against
    // the reference on shapes no hand-built fixture enumerates.
    let mut candidates_seen = 0;
    let mut resolved = 0;
    for seed in 1..=64u64 {
        let bytes = synthetic_eocd_container(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        let (candidates, hits) = assert_indexed_matches_reference(&format!("seed {seed}"), &bytes);
        candidates_seen += candidates;
        resolved += hits;
    }
    // Guard the sweep against silently degenerating into fixtures with
    // no candidates or none that resolve.
    assert!(
        candidates_seen > 64,
        "sweep produced {candidates_seen} candidates"
    );
    assert!(resolved > 0, "sweep resolved no candidate");
}

#[test]
fn dual_signature_floods_resolve_to_the_directory_of_the_clean_archive() {
    // A real archive plus decoy end records whose declared directory
    // offsets point into a flood of central-directory and zip64-end
    // signatures: every decoy must resolve exactly as the pre-index
    // reference decides (none of them to a walkable directory), so the
    // audited union and the sniffed parts stay the real entries.
    let owned: Vec<(String, Vec<u8>)> = (0..24)
        .map(|i| (format!("part{i}.txt"), format!("body {i}").into_bytes()))
        .collect();
    let parts: Vec<(&str, &[u8])> = owned
        .iter()
        .map(|(name, body)| (name.as_str(), body.as_slice()))
        .collect();
    let clean = zip_of(&parts);
    let eocd_at = clean.len() - 22;
    let mut flood = clean[..eocd_at].to_vec();

    // A region of central signatures whose record bodies cannot parse,
    // then a region of zip64 end records no decoy locator can reach.
    let unparsable_cd = flood.len();
    flood.extend_from_slice(&ZIP_CENTRAL_SIG);
    flood.extend(std::iter::repeat_n(0xFFu8, 42));
    flood.extend_from_slice(&ZIP_CENTRAL_SIG);
    flood.extend(std::iter::repeat_n(0xFFu8, 42));
    let zip64_flood_at = flood.len();
    for _ in 0..64 {
        flood.extend(Zip64Record::honest(1).encode());
    }

    for _ in 0..200 {
        flood.extend(zip32_end_record(0, 0, 1, 1, 0, unparsable_cd as u32));
    }
    for _ in 0..200 {
        flood.extend(zip64_locator(0, zip64_flood_at as u64, 1));
        flood.extend(sentinel_zip32_end_record());
    }
    // The real end record stays last, where the backward candidate scan
    // meets it first and the decoys behind it are the rest of the union.
    flood.extend_from_slice(&clean[eocd_at..]);

    // All 401 candidates are visited: the 200 zip32 decoys resolve to
    // the unparsable signature run (their walk then fails), the 200
    // zip64 decoys resolve to no record at all, and only the real end
    // record resolves to a walkable directory.
    assert_eq!(
        assert_indexed_matches_reference("dual_flood", &flood),
        (401, 201)
    );
    assert_eq!(audited_parts(&flood), audited_parts(&clean));
    let sniffed: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&flood))
        .expect("flood must still sniff a directory")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    let clean_sniffed: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&clean))
        .expect("clean archive must sniff a directory")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(sniffed, clean_sniffed);
}

#[test]
fn sparse_central_signature_index_is_exact_across_stride_boundaries() {
    let mut bytes = vec![b'x'; CENTRAL_SIG_STRIDE * 6];
    let p0 = 16;
    // Cluster 1: skipped sig at prev + stride - 1, stored sig at prev + stride.
    // Cluster 2: skipped sig at prev2 + stride - 1, stored sig at prev2 + stride + 1.
    let p1 = p0 + CENTRAL_SIG_STRIDE * 3;
    let placements = [
        p0,
        p0 + CENTRAL_SIG_STRIDE - 1,
        p0 + CENTRAL_SIG_STRIDE,
        p1,
        p1 + CENTRAL_SIG_STRIDE - 1,
        p1 + CENTRAL_SIG_STRIDE + 1,
    ];
    for at in placements {
        bytes[at..at + 4].copy_from_slice(&ZIP_CENTRAL_SIG);
    }

    let mut index = EocdScanIndex {
        direct_central_scan_bytes: bytes.len(),
        ..EocdScanIndex::new(&bytes, 0)
    };
    let query_points = [
        0,
        p0,
        p0 + 1,
        p0 + CENTRAL_SIG_STRIDE - 5,
        p0 + CENTRAL_SIG_STRIDE - 2,
        p0 + CENTRAL_SIG_STRIDE - 1,
        p0 + CENTRAL_SIG_STRIDE,
        p0 + CENTRAL_SIG_STRIDE + 1,
        p1 - 1,
        p1,
        p1 + 1,
        p1 + CENTRAL_SIG_STRIDE - 2,
        p1 + CENTRAL_SIG_STRIDE - 1,
        p1 + CENTRAL_SIG_STRIDE,
        p1 + CENTRAL_SIG_STRIDE + 1,
        p1 + CENTRAL_SIG_STRIDE + 2,
        bytes.len() - 4,
    ];
    let limit_points = [
        p0 + CENTRAL_SIG_STRIDE - 1,
        p0 + CENTRAL_SIG_STRIDE + 2,
        p0 + CENTRAL_SIG_STRIDE + 3,
        p0 + CENTRAL_SIG_STRIDE + 4,
        p1 + CENTRAL_SIG_STRIDE + 2,
        p1 + CENTRAL_SIG_STRIDE + 3,
        p1 + CENTRAL_SIG_STRIDE + 4,
        p1 + CENTRAL_SIG_STRIDE + 5,
        bytes.len(),
    ];
    for &stated in &query_points {
        for &limit in &limit_points {
            if stated >= limit {
                continue;
            }
            let got = index
                .locate_cd_base(stated, limit)
                .expect("sparse index must not error on valid test buffer");
            let expected = reference_locate_cd_base(&bytes, stated as u64, limit);
            assert_eq!(
                got, expected,
                "stated={stated}, limit={limit}: sparse index drifted from reference"
            );
        }
    }
    assert!(index.sparse_central_sigs.is_some());
}

#[test]
fn dense_central_signature_flood_stays_exact_with_bounded_index_memory() {
    let dense_len = CENTRAL_SIG_STRIDE * 32;
    let gap_len = CENTRAL_SIG_STRIDE * 4;
    let mut bytes = Vec::with_capacity(dense_len + gap_len + 22 * 16);
    while bytes.len() < dense_len {
        bytes.extend_from_slice(&ZIP_CENTRAL_SIG);
    }
    let gap_start = bytes.len();
    bytes.resize(gap_start + gap_len, 0);
    // Enough decoys scanning the empty gap to exhaust direct_central_scan_bytes
    // and force the bounded fallback index across the dense flood.
    for _ in 0..16 {
        bytes.extend(zip32_end_record(0, 0, 1, 1, 0, gap_start as u32));
    }

    let candidates = eocd_candidates(&bytes);
    let (index, retained) = measure_retained(|| {
        let mut index = EocdScanIndex::new(&bytes, 0);
        for &pos in &candidates {
            assert!(
                resolve_eocd(&mut index, pos)
                    .expect("sparse index must fit within cap")
                    .is_none()
            );
        }
        index
    });
    let (stride, sigs) = index
        .sparse_central_sigs
        .as_ref()
        .expect("multi-decoy gap misses must engage sparse_central_sigs");
    assert_eq!(*stride, CENTRAL_SIG_STRIDE);
    assert!(
        !sigs.is_empty(),
        "the dense flood must index central signatures"
    );
    assert!(
        sigs.len() <= bytes.len() / CENTRAL_SIG_STRIDE + 1,
        "sparse_central_sigs kept {} entries for {} bytes",
        sigs.len(),
        bytes.len()
    );
    assert!(
        retained.live_bytes <= bytes.len() / 8,
        "dense flood retained {} live bytes for {} bytes",
        retained.live_bytes,
        bytes.len()
    );
    assert_eq!(
        assert_indexed_matches_reference("dense_central_flood", &bytes),
        (16, 0)
    );
}

#[test]
fn dense_zip64_flood_targeting_one_locator_deduplicates_and_preserves_hard_rejection() {
    for (label, first_bad) in [
        (
            "disk_mismatch",
            Zip64Record {
                disk: 1,
                ..Zip64Record::honest(0)
            },
        ),
        (
            "on_this_disk_exceeds_count",
            Zip64Record {
                on_this_disk: 1,
                ..Zip64Record::honest(0)
            },
        ),
    ] {
        let record_count = 200;
        let locator_at = record_count * 56;
        let mut records = Vec::with_capacity(record_count);
        for i in 0..record_count {
            let offset = i * 56;
            let mut rec = if i == 0 {
                first_bad
            } else {
                Zip64Record::honest(0)
            };
            rec.size = (locator_at - offset - 12) as u64;
            records.push((offset, rec));
        }
        let bytes = zip64_layout(&records, locator_at, (0, 0, 1));
        let candidates = eocd_candidates(&bytes);
        assert_eq!(candidates.len(), 1);
        let mut index = EocdScanIndex {
            direct_zip64_scan_bytes: bytes.len(),
            max_zip64_entries: 1,
            ..EocdScanIndex::new(&bytes, 0)
        };
        let resolved = resolve_eocd(&mut index, candidates[0])
            .expect("single-locator flood must deduplicate within cap");
        assert!(
            resolved.is_none(),
            "{label}: first matching record must hard-reject the candidate"
        );
        let map = index
            .zip64_first_match
            .as_ref()
            .expect("forced-indexed pass must populate zip64_first_match");
        assert_eq!(
            map.len(),
            1,
            "{label}: 200 records targeting one locator must deduplicate to 1 map entry"
        );
        assert_eq!(map.get(&locator_at), Some(&0));
        assert_eq!(assert_indexed_matches_reference(label, &bytes), (1, 0));
    }
}

#[test]
fn distinct_zip64_locator_cap_fails_closed_in_audit_and_sniff() {
    // 6 distinct valid ZIP64 (record, locator, sentinel EOCD) units.
    let mut bytes = Vec::new();
    for _ in 0..6 {
        let record_at = bytes.len();
        bytes.extend(Zip64Record::honest(0).encode());
        bytes.extend(zip64_locator(0, record_at as u64, 1));
        bytes.extend(sentinel_zip32_end_record());
    }

    // At the exact cap (6), both audit and sniff succeed cleanly.
    let exact_index = EocdScanIndex {
        direct_zip64_scan_bytes: bytes.len(),
        max_zip64_entries: 6,
        ..EocdScanIndex::new(&bytes, 0)
    };
    assert!(
        first_eocd_zip_parts_with_index(exact_index).is_some_and(|parts| parts.is_empty()),
        "exact cap must resolve cleanly"
    );

    // One over the cap (5 < 6), zip_parts fails closed with a budget error
    // and first_eocd_zip_parts returns None immediately.
    let capped_audit = EocdScanIndex {
        direct_zip64_scan_bytes: bytes.len(),
        max_zip64_entries: 5,
        ..EocdScanIndex::new(&bytes, 0)
    };
    match zip_parts_with_index(capped_audit, usize::MAX) {
        Err(ZipAuditError::DirectoryUnparsed { why }) => {
            assert!(
                why.contains("signature-index budget"),
                "unexpected error: {why}"
            );
        }
        Err(other) => panic!("expected DirectoryUnparsed, got {other:?}"),
        Ok(_) => panic!("exceeding the zip64 index cap must fail closed"),
    }

    let capped_sniff = EocdScanIndex {
        direct_zip64_scan_bytes: bytes.len(),
        max_zip64_entries: 5,
        ..EocdScanIndex::new(&bytes, 0)
    };
    assert!(
        first_eocd_zip_parts_with_index(capped_sniff).is_none(),
        "sniff must fail closed to None when the zip64 index cap is exceeded"
    );
}

#[test]
fn normal_and_single_decoy_scans_allocate_neither_eocd_index() {
    let zip32 = zip_of(&[("a.txt", b"alpha")]);
    let prepended = [b"#!/bin/sh\n".as_slice(), &zip32].concat();
    let zip64 = zip64_of(&[("a.txt", b"alpha")]);
    for (label, bytes) in [
        ("zip32", zip32.as_slice()),
        ("prepended_zip32", prepended.as_slice()),
        ("zip64", zip64.as_slice()),
    ] {
        let candidates = eocd_candidates(bytes);
        let (index, retained) = measure_retained(|| {
            let mut index = EocdScanIndex::new(bytes, 0);
            for &pos in &candidates {
                let _ = resolve_eocd(&mut index, pos).expect("normal scan must not error");
            }
            index
        });
        assert!(
            index.sparse_central_sigs.is_none(),
            "{label}: normal scan must not build sparse_central_sigs"
        );
        assert!(
            index.zip64_first_match.is_none(),
            "{label}: normal scan must not build zip64_first_match"
        );
        assert_eq!(
            retained.live_bytes, 0,
            "{label}: normal scan retained fallback-index memory"
        );
    }
}

#[test]
fn forced_index_windowed_walk_matches_direct_walk_with_nonzero_base() {
    let padding = vec![b'p'; 64 * 1024];
    let parts: [(&str, &[u8]); 2] = [("mimetype", b"application/epub+zip"), ("big.bin", &padding)];
    let zip32 = zip_of(&parts);
    let prepended_zip32 = [vec![b'x'; 2048].as_slice(), &zip32].concat();
    let zip64 = zip64_of(&parts);

    for (label, archive, expect_sparse, expect_zip64_map) in [
        ("prepended_zip32", prepended_zip32, true, false),
        ("zip64", zip64, false, true),
    ] {
        let base = archive.len() - 4096;
        assert!(base > 0, "{label}: test requires a nonzero window base");
        let window = &archive[base..];
        let candidates = eocd_candidates(window);
        assert!(
            !candidates.is_empty(),
            "{label}: tail window must contain EOCD"
        );

        let mut direct_index = EocdScanIndex::new(window, base as u64);
        let direct_results: Vec<_> = candidates
            .iter()
            .map(|&pos| {
                resolve_eocd(&mut direct_index, pos)
                    .expect("direct windowed scan must not error")
                    .map(|found| (found.records, found.base, found.delta))
            })
            .collect();
        let (forced_index, retained) = measure_retained(|| {
            let mut forced_index = EocdScanIndex {
                direct_central_scan_bytes: window.len(),
                direct_zip64_scan_bytes: window.len(),
                ..EocdScanIndex::new(window, base as u64)
            };
            for (&pos, &expected) in candidates.iter().zip(&direct_results) {
                let forced = resolve_eocd(&mut forced_index, pos)
                    .expect("forced-index windowed scan must not error")
                    .map(|found| (found.records, found.base, found.delta));
                assert_eq!(
                    forced, expected,
                    "{label}: forced-index windowed resolution drifted from direct walk at pos={pos}"
                );
            }
            forced_index
        });
        assert!(
            retained.live_bytes > 0,
            "{label}: forced-index path must build its bounded fallback index"
        );
        assert_eq!(
            forced_index.sparse_central_sigs.is_some(),
            expect_sparse,
            "{label}: sparse_central_sigs engagement mismatch"
        );
        assert_eq!(
            forced_index.zip64_first_match.is_some(),
            expect_zip64_map,
            "{label}: zip64_first_match engagement mismatch"
        );

        let whole_parts: Vec<(Vec<u8>, u16, u64)> =
            first_eocd_zip_parts(ZipWindow::whole(&archive))
                .expect("whole archive must resolve")
                .into_iter()
                .map(|part| (part.name.to_vec(), part.method, part.header_start))
                .collect();
        let forced_parts: Vec<(Vec<u8>, u16, u64)> =
            first_eocd_zip_parts_with_index(EocdScanIndex {
                direct_central_scan_bytes: window.len(),
                direct_zip64_scan_bytes: window.len(),
                ..EocdScanIndex::new(window, base as u64)
            })
            .expect("forced-index tail window must resolve")
            .into_iter()
            .map(|part| (part.name.to_vec(), part.method, part.header_start))
            .collect();
        assert_eq!(
            forced_parts, whole_parts,
            "{label}: forced-index tail window parts drifted from whole-input walk"
        );

        // A window starting AFTER the directory/zip64 record must reject
        // identically on both direct and forced-index paths.
        let tiny_base = archive.len() - 64;
        let tiny_window = &archive[tiny_base..];
        assert!(
            first_eocd_zip_parts_with_index(EocdScanIndex::new(tiny_window, tiny_base as u64))
                .is_none(),
            "{label}: direct walk must reject a directory starting before window base"
        );
        assert!(
            first_eocd_zip_parts_with_index(EocdScanIndex {
                direct_central_scan_bytes: tiny_window.len(),
                direct_zip64_scan_bytes: tiny_window.len(),
                ..EocdScanIndex::new(tiny_window, tiny_base as u64)
            })
            .is_none(),
            "{label}: forced-index walk must reject a directory starting before window base"
        );
    }
}

#[test]
fn a_seekable_zip64_fallback_honours_the_total_entries_sentinel() {
    assert_eq!(
        seekable_part_names(large_prepended_zip64(false)),
        [b"payload.bin".to_vec(), b"word/document.xml".to_vec()]
    );
}

#[test]
fn a_seekable_zip64_fallback_uses_the_first_record_matching_the_locator() {
    assert_eq!(
        seekable_part_names(large_prepended_zip64(true)),
        [b"payload.bin".to_vec(), b"word/document.xml".to_vec()]
    );
}

#[test]
fn a_tail_window_walks_the_same_directory_a_whole_input_walk_does() {
    use std::io::{Seek as _, SeekFrom};

    // The late-container resolver reads only a file's tail window, so
    // every declared offset in the footer is input-absolute while the walk
    // sees window coordinates. Both footers must resolve to the same parts
    // the whole-input walk finds: the directory (and the metadata that
    // names the format) can lie far past a 64 KiB sniff prefix.
    let padding = vec![b'p'; LATE_ZIP_WINDOW_BYTES + 512 * 1024];
    let parts: [(&str, &[u8]); 2] = [("mimetype", b"application/epub+zip"), ("big.bin", &padding)];
    let deflated = zip_container(&[
        ("mimetype", 8, b"application/epub+zip", None),
        ("big.bin", 0, &padding, None),
    ]);
    for (label, archive) in [
        ("zip32", zip_of(&parts)),
        ("zip64", zip64_of(&parts)),
        ("zip32-deflated", deflated),
    ] {
        let names = |window: ZipWindow<'_>| -> Vec<Vec<u8>> {
            first_eocd_zip_parts(window)
                .unwrap_or_else(|| panic!("{label}: no directory resolved"))
                .into_iter()
                .map(|part| part.name.to_vec())
                .collect()
        };
        let whole = names(ZipWindow::whole(&archive));
        assert_eq!(whole.len(), parts.len(), "{label}: {whole:?}");
        let base = archive.len() - 4096;
        let windowed = names(ZipWindow {
            bytes: &archive[base..],
            base: base as u64,
        });
        assert_eq!(windowed, whole, "{label}: window walk drifted");
        assert_eq!(sniff(&archive), Some("epub"), "{label}");

        let prefix = &archive[..SNIFF_PREFIX_BYTES];
        assert_eq!(
            sniff_late_zip_bytes(&archive, prefix, None),
            Some(Kind::Epub),
            "{label}: resident late resolution did not classify the outer package"
        );

        let path = std::env::temp_dir().join(format!(
            "tors-late-container-{label}-{}",
            std::process::id()
        ));
        std::fs::write(&path, &archive).expect("write late-container fixture");
        let mut file = std::fs::File::open(&path).expect("open late-container fixture");
        let len = file.metadata().expect("stat late-container fixture").len();
        file.seek(SeekFrom::Start(SNIFF_PREFIX_BYTES as u64))
            .expect("position late-container fixture after its prefix");
        let resolved = sniff_late_zip_container(&mut file, len, prefix, None)
            .expect("read late-container fixture");
        let cursor = file.stream_position().expect("read restored cursor");
        drop(file);
        std::fs::remove_file(&path).expect("remove late-container fixture");
        assert_eq!(
            resolved,
            Some(Kind::Epub),
            "{label}: file late resolution did not classify the outer package"
        );
        assert_eq!(
            cursor, SNIFF_PREFIX_BYTES as u64,
            "{label}: cursor was not restored"
        );
    }
}

#[test]
fn all_three_cd_walkers_reject_a_mid_walk_failing_trailing_eocd_and_agree_on_the_earlier_directory()
{
    let mut bytes = Vec::new();
    let off_a = bytes.len() as u32;
    write_stored_local(&mut bytes, b"alpha.txt", b"hello");
    let off_b = bytes.len() as u32;
    write_stored_local(&mut bytes, b"beta.txt", b"world!");

    // Valid central directory + EOCD #1.
    let cd1_start = bytes.len();
    write_stored_cd(&mut bytes, b"alpha.txt", b"hello", off_a, &[]);
    write_stored_cd(&mut bytes, b"beta.txt", b"world!", off_b, &[]);
    let cd1_size = (bytes.len() - cd1_start) as u32;
    write_eocd(&mut bytes, 2, 2, cd1_size, cd1_start as u32, &[]);

    // Trailing central directory #2 whose first record is valid and whose
    // second record has a corrupted signature mid-walk, followed by EOCD #2.
    let cd2_start = bytes.len();
    write_stored_cd(&mut bytes, b"decoy.txt", b"hello", off_a, &[]);
    let bad_record_start = bytes.len();
    write_stored_cd(&mut bytes, b"broken.txt", b"world!", off_b, &[]);
    bytes[bad_record_start..bad_record_start + 4].copy_from_slice(b"NOPE");
    let cd2_size = (bytes.len() - cd2_start) as u32;
    write_eocd(&mut bytes, 2, 2, cd2_size, cd2_start as u32, &[]);

    let expected: Vec<Vec<u8>> = vec![b"alpha.txt".to_vec(), b"beta.txt".to_vec()];

    let union_names: Vec<Vec<u8>> = zip_parts(&bytes, usize::MAX)
        .expect("zip_parts resolves earlier valid directory")
        .expect("bytes carry EOCD signatures")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(union_names, expected);

    let first_names: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&bytes))
        .expect("first_eocd_zip_parts falls back to earlier valid directory")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(first_names, expected);

    let mut cursor = std::io::Cursor::new(bytes.as_slice());
    let seekable_names: Vec<Vec<u8>> =
        with_seekable_zip_parts(&mut cursor, bytes.len() as u64, |_, parts| {
            parts.iter().map(|part| part.name.to_vec()).collect()
        })
        .expect("with_seekable_zip_parts resolves earlier valid directory")
        .expect("bytes carry EOCD signatures");
    assert_eq!(seekable_names, expected);

    // Under FailClosed dispatch, a negative inspect outcome succeeds cleanly
    // only when the corrupted trailing candidate returned Rejected (not OverCap).
    let mut cursor = std::io::Cursor::new(bytes.as_slice());
    let fail_closed = inspect_seekable_zip_fail_closed(
        &mut cursor,
        bytes.len() as u64,
        |_, parts| -> Result<bool, ()> {
            let names: Vec<Vec<u8>> = parts.iter().map(|part| part.name.to_vec()).collect();
            assert_eq!(names, expected);
            Ok(false)
        },
        |_| false,
    );
    assert!(
        matches!(fail_closed, Ok(Some(Ok(false)))),
        "mid-walk failure must map to Rejected rather than OverCap, got {fail_closed:?}"
    );
}

#[test]
fn all_three_cd_walkers_share_one_based_failure_memo_across_same_base_record_counts() {
    // Direct check that DirState::record_failure retains the smallest failure index.
    let mut state = DirState::default();
    state.record_failure(5);
    state.record_failure(3);
    state.record_failure(7);
    assert_eq!(state.failed_at, Some(3));

    const VALID_COUNT: usize = 60;
    const EXTRA_DECOYS: usize = 40;

    let mut bytes = Vec::new();
    let local_offset = bytes.len() as u32;
    write_stored_local(&mut bytes, b"f.txt", b"x");

    let cd_base = bytes.len();
    let mut expected = Vec::with_capacity(VALID_COUNT);
    for idx in 0..VALID_COUNT {
        let name = format!("p{idx:02}.txt");
        write_stored_cd(&mut bytes, name.as_bytes(), b"x", local_offset, &[]);
        expected.push(name.into_bytes());
    }
    let valid_cd_size = (bytes.len() - cd_base) as u32;

    // Record index 60 fails mid-walk (1-based failure index 61).
    let bad_record_start = bytes.len();
    write_stored_cd(&mut bytes, b"bad.txt", b"x", local_offset, &[]);
    bytes[bad_record_start..bad_record_start + 4].copy_from_slice(b"NOPE");

    // Pad with enough trailing records so candidates declaring up to 101 records
    // from cd_base pass the physical-size precheck (records * 46 <= remaining).
    for idx in 0..EXTRA_DECOYS {
        let name = format!("t{idx:02}.txt");
        write_stored_cd(&mut bytes, name.as_bytes(), b"x", local_offset, &[]);
    }
    let full_cd_size = (bytes.len() - cd_base) as u32;

    // EOCDs are scanned backwards from EOF:
    // 1. Trailing candidate asks for 61 records at cd_base, fails at idx 60 -> FailedAt(61).
    // 2. 40 middle candidates ask for 62..=101 records at the same (cd_base, delta=0);
    //    the memo must skip all 40 at zero budget cost (walking them would spend
    //    40 * 61 = 2,440 > 1,024 steps and exhaust the audit budget).
    // 3. Earliest candidate asks for 60 records at the same (cd_base, delta=0);
    //    because FailedAt is 1-based (60 < 61), it must NOT be suppressed.
    write_eocd(
        &mut bytes,
        VALID_COUNT as u16,
        VALID_COUNT as u16,
        valid_cd_size,
        cd_base as u32,
        &[],
    );
    for extra in 2..=(EXTRA_DECOYS + 1) {
        let count = (VALID_COUNT + extra) as u16;
        write_eocd(&mut bytes, count, count, full_cd_size, cd_base as u32, &[]);
    }
    let fail_count = (VALID_COUNT + 1) as u16;
    write_eocd(
        &mut bytes,
        fail_count,
        fail_count,
        full_cd_size,
        cd_base as u32,
        &[],
    );

    let union_names: Vec<Vec<u8>> = zip_parts(&bytes, usize::MAX)
        .expect("zip_parts must resolve valid 60-record candidate after same-base failure at 61")
        .expect("bytes carry EOCD signatures")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(union_names, expected);

    let first_names: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&bytes))
        .expect(
            "first_eocd_zip_parts must resolve valid 60-record candidate after same-base failure at 61",
        )
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(first_names, expected);

    let mut cursor = std::io::Cursor::new(bytes.as_slice());
    let seekable_names: Vec<Vec<u8>> =
        with_seekable_zip_parts(&mut cursor, bytes.len() as u64, |_, parts| {
            parts.iter().map(|part| part.name.to_vec()).collect()
        })
        .expect(
            "with_seekable_zip_parts must resolve valid 60-record candidate after same-base failure at 61",
        )
        .expect("bytes carry EOCD signatures");
    assert_eq!(seekable_names, expected);
}

#[test]
fn all_three_cd_walkers_fail_closed_on_cd_record_budget_exhaustion() {
    fn build_archive(decoy_eocds: usize) -> Vec<u8> {
        let mut bytes = Vec::new();
        let local_offset = bytes.len() as u32;
        write_stored_local(&mut bytes, b"ok.txt", b"ok");

        // Earlier valid directory + EOCD #0 so resolution succeeds whenever
        // the trailing decoys stay within the cumulative CD record budget.
        let cd0_start = bytes.len();
        write_stored_cd(&mut bytes, b"ok.txt", b"ok", local_offset, &[]);
        let cd0_size = (bytes.len() - cd0_start) as u32;
        write_eocd(&mut bytes, 1, 1, cd0_size, cd0_start as u32, &[]);

        // 60 valid records of equal width followed by 1 corrupted record.
        // Pointing each trailing EOCD at a distinct record start gives every
        // candidate a distinct (base, delta) key so the failure memo cannot
        // collapse them and each walks until the corrupted record.
        let mut record_starts = Vec::with_capacity(60);
        for _ in 0..60 {
            record_starts.push(bytes.len());
            write_stored_cd(&mut bytes, b"a", b"ok", local_offset, &[]);
        }
        let bad_record_start = bytes.len();
        write_stored_cd(&mut bytes, b"b", b"ok", local_offset, &[]);
        bytes[bad_record_start..bad_record_start + 4].copy_from_slice(b"NOPE");
        let run_end = bytes.len();

        for (i, &start) in record_starts.iter().take(decoy_eocds).enumerate() {
            let count = (60 - i + 1) as u16;
            let size = (run_end - start) as u32;
            write_eocd(&mut bytes, count, count, size, start as u32, &[]);
        }
        bytes
    }

    // Positive control: 10 decoys walk 565 <= 1,024 records and fall back to ok.txt.
    let under_budget = build_archive(10);
    let expected = vec![b"ok.txt".to_vec()];
    let union_ok: Vec<Vec<u8>> = zip_parts(&under_budget, usize::MAX)
        .expect("under-budget zip_parts resolves")
        .expect("EOCD present")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(union_ok, expected);
    let first_ok: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&under_budget))
        .expect("under-budget first_eocd_zip_parts resolves")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(first_ok, expected);
    let mut ok_cursor = std::io::Cursor::new(under_budget.as_slice());
    let seekable_ok: Vec<Vec<u8>> =
        with_seekable_zip_parts(&mut ok_cursor, under_budget.len() as u64, |_, parts| {
            parts.iter().map(|part| part.name.to_vec()).collect()
        })
        .expect("under-budget seekable walker resolves")
        .expect("EOCD present");
    assert_eq!(seekable_ok, expected);

    // Exhausted budget: 25 decoys walk 1,225 > 1,024 records in a ~3.5 KiB buffer,
    // stopping all three walkers before reaching the valid earlier directory.
    let over_budget = build_archive(25);
    match zip_parts(&over_budget, usize::MAX) {
        Err(ZipAuditError::DirectoryUnparsed { why }) => {
            assert!(
                why.contains("central-directory audit budget"),
                "unexpected zip_parts error: {why}"
            );
        }
        Err(other) => panic!("expected DirectoryUnparsed budget refusal, got {other:?}"),
        Ok(_) => panic!("expected zip_parts budget refusal, got Ok"),
    }
    assert!(
        first_eocd_zip_parts(ZipWindow::whole(&over_budget)).is_none(),
        "first_eocd_zip_parts must return None on CD budget exhaustion"
    );
    let mut cursor = std::io::Cursor::new(over_budget.as_slice());
    match with_seekable_zip_parts(&mut cursor, over_budget.len() as u64, |_, _| ()) {
        Err(ZipSeekError::OverCap(why)) => {
            assert!(
                why.contains("central-directory audit budget"),
                "unexpected seekable error: {why}"
            );
        }
        other => panic!("expected ZipSeekError::OverCap on budget exhaustion, got {other:?}"),
    }
    let mut cursor = std::io::Cursor::new(over_budget.as_slice());
    match inspect_seekable_zip_fail_closed(
        &mut cursor,
        over_budget.len() as u64,
        |_, _| -> Result<bool, ()> { Ok(false) },
        |_| false,
    ) {
        Err(ZipSeekError::OverCap(why)) => {
            assert!(
                why.contains("central-directory audit budget"),
                "unexpected fail-closed seekable error: {why}"
            );
        }
        other => {
            panic!("expected fail-closed ZipSeekError::OverCap on budget exhaustion, got {other:?}")
        }
    }
}

/// Build a valid archive followed by a flood of EOCD candidates that all fail
/// at distinct `(base, delta)` memo keys: every candidate declares one record
/// at the same malformed central signature, reached through a distinct stated
/// directory offset so the prepend delta varies across keys.
fn varying_delta_failure_flood(distinct_candidates: usize) -> Vec<u8> {
    let mut bytes = zip_of(&[("ok.txt", b"ok")]);
    let filler_start = bytes.len();
    // Keep every declared offset strictly after the valid archive so the only
    // central signature the search can find is the malformed record.
    let filler_len = distinct_candidates + 72;
    bytes.resize(filler_start + filler_len, b'x');
    let cd_base = bytes.len();
    bytes.extend_from_slice(&ZIP_CENTRAL_SIG);
    bytes.extend(std::iter::repeat_n(0xFFu8, 42));
    for delta in 1..=distinct_candidates {
        let stated = (cd_base - delta) as u32;
        write_eocd(&mut bytes, 1, 1, 0, stated, &[]);
    }
    bytes
}

#[test]
fn recording_cap_walker_reports_a_skipped_trailing_over_cap_candidate() {
    let count = SNIFF_MAX_ZIP_ENTRIES + 1;
    // A zip64 record must sit past `count * 46` bytes of declared directory
    // to match the locator; place the earlier valid archive in the tail
    // window just before it so the backward scan can still resolve it.
    let archive = zip_of(&[("ok.txt", b"ok")]);
    let record_at = usize::try_from(count * 46).expect("fixture offset fits usize");
    let mut bytes = vec![0u8; record_at - archive.len()];
    bytes.extend_from_slice(&archive);
    let mut record = Zip64Record::honest(count);
    record.cd_offset = 0;
    bytes.extend(record.encode());
    bytes.extend(zip64_locator(0, record_at as u64, 1));
    bytes.extend(sentinel_zip32_end_record());

    let mut first = std::io::Cursor::new(bytes.as_slice());
    let names: Vec<Vec<u8>> =
        with_seekable_zip_parts(&mut first, bytes.len() as u64, |_, parts| {
            parts.iter().map(|part| part.name.to_vec()).collect()
        })
        .expect("first-resolving walker skips the over-cap trailing candidate")
        .expect("the earlier valid directory resolves");
    assert_eq!(names, vec![b"ok.txt".to_vec()]);

    let mut recording = std::io::Cursor::new(bytes.as_slice());
    let (names, skipped): (Vec<Vec<u8>>, Option<&'static str>) =
        with_seekable_zip_parts_recording_cap(
            &mut recording,
            bytes.len() as u64,
            |_, parts, skipped| {
                (
                    parts.iter().map(|part| part.name.to_vec()).collect(),
                    skipped,
                )
            },
        )
        .expect("recording walker resolves the earlier valid directory")
        .expect("the earlier valid directory resolves");
    assert_eq!(names, vec![b"ok.txt".to_vec()]);
    let skipped = skipped.expect("over-cap trailing candidate must be reported");
    assert!(
        skipped.contains("100,000-entry"),
        "unexpected skipped-cap reason: {skipped}"
    );

    let mut fail_closed = std::io::Cursor::new(bytes.as_slice());
    match with_seekable_zip_parts_fail_closed(&mut fail_closed, bytes.len() as u64, |_, _| ()) {
        Err(ZipSeekError::OverCap(why)) => {
            assert!(
                why.contains("100,000-entry"),
                "unexpected fail-closed refusal: {why}"
            );
        }
        other => panic!("selected reads must refuse the over-cap candidate, got {other:?}"),
    }
}

#[test]
fn varying_delta_failure_flood_is_bounded_by_the_directory_memo_cap() {
    let cap = MAX_DIRECTORY_MEMO_ENTRIES;
    let expected = vec![b"ok.txt".to_vec()];

    // One candidate short of the cap plus the earlier valid directory (the
    // last memoized state in the union lane) still resolves on every walker.
    // The fixture's walked-record budget is larger than the memo cap, so the
    // over-cap fixture below proves the memo bound refuses first.
    let at_cap = varying_delta_failure_flood(cap - 1);
    assert!(
        max_audited_cd_records(at_cap.len()) > cap as u64 + 1,
        "fixture record budget {} must exceed the memo cap {cap}",
        max_audited_cd_records(at_cap.len())
    );

    let union_at_cap: Vec<Vec<u8>> = zip_parts(&at_cap, usize::MAX)
        .expect("at-cap flood still resolves the earlier valid directory")
        .expect("bytes carry EOCD signatures")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(union_at_cap, expected);

    let first_at_cap: Vec<Vec<u8>> = first_eocd_zip_parts(ZipWindow::whole(&at_cap))
        .expect("at-cap flood still resolves the earlier valid directory")
        .into_iter()
        .map(|part| part.name.to_vec())
        .collect();
    assert_eq!(first_at_cap, expected);

    let first_closed_at_cap: Vec<Vec<u8>> =
        first_eocd_zip_parts_fail_closed(ZipWindow::whole(&at_cap))
            .expect("at-cap flood still resolves the earlier valid directory")
            .into_iter()
            .map(|part| part.name.to_vec())
            .collect();
    assert_eq!(first_closed_at_cap, expected);

    let mut cursor = std::io::Cursor::new(at_cap.as_slice());
    let seekable_at_cap: Vec<Vec<u8>> =
        with_seekable_zip_parts(&mut cursor, at_cap.len() as u64, |_, parts| {
            parts.iter().map(|part| part.name.to_vec()).collect()
        })
        .expect("at-cap seekable flood resolves the earlier valid directory")
        .expect("bytes carry EOCD signatures");
    assert_eq!(seekable_at_cap, expected);

    let mut cursor = std::io::Cursor::new(at_cap.as_slice());
    let seekable_closed_at_cap: Vec<Vec<u8>> =
        with_seekable_zip_parts_fail_closed(&mut cursor, at_cap.len() as u64, |_, parts| {
            parts.iter().map(|part| part.name.to_vec()).collect()
        })
        .expect("at-cap fail-closed seekable flood resolves the earlier valid directory")
        .expect("bytes carry EOCD signatures");
    assert_eq!(seekable_closed_at_cap, expected);

    let mut cursor = std::io::Cursor::new(at_cap.as_slice());
    let inspected_at_cap = inspect_seekable_zip_fail_closed(
        &mut cursor,
        at_cap.len() as u64,
        |_, parts| -> Result<bool, ()> {
            assert_eq!(
                parts
                    .iter()
                    .map(|part| part.name.to_vec())
                    .collect::<Vec<_>>(),
                expected
            );
            Ok(false)
        },
        |_| false,
    );
    assert!(
        matches!(inspected_at_cap, Ok(Some(Ok(false)))),
        "at-cap inspection must resolve the earlier valid directory, got {inspected_at_cap:?}"
    );

    // One distinct candidate past the cap crosses the bounded memo on every
    // walker, even though the earlier valid directory still exists and the
    // record-walk budget has room. Both in-memory and seekable lanes refuse.
    let over_cap = varying_delta_failure_flood(cap + 1);
    assert!(
        max_audited_cd_records(over_cap.len()) > cap as u64 + 1,
        "fixture record budget {} must exceed the memo cap {cap}",
        max_audited_cd_records(over_cap.len())
    );

    match zip_parts(&over_cap, usize::MAX) {
        Err(ZipAuditError::DirectoryUnparsed { why }) => {
            assert!(
                why.contains("directory-state memo cap"),
                "unexpected zip_parts error: {why}"
            );
        }
        Err(other) => panic!("expected DirectoryUnparsed memo refusal, got {other:?}"),
        Ok(_) => panic!("a varying-delta flood past the memo cap must fail closed"),
    }
    assert!(
        first_eocd_zip_parts(ZipWindow::whole(&over_cap)).is_none(),
        "first_eocd_zip_parts must fail closed past the memo cap"
    );
    assert!(
        first_eocd_zip_parts_fail_closed(ZipWindow::whole(&over_cap)).is_none(),
        "first_eocd_zip_parts_fail_closed must fail closed past the memo cap"
    );

    let mut cursor = std::io::Cursor::new(over_cap.as_slice());
    match with_seekable_zip_parts(&mut cursor, over_cap.len() as u64, |_, _| ()) {
        Err(ZipSeekError::OverCap(why)) => {
            assert!(
                why.contains("directory-state memo cap"),
                "unexpected seekable error: {why}"
            );
        }
        other => panic!("expected ZipSeekError::OverCap past the memo cap, got {other:?}"),
    }
    let mut cursor = std::io::Cursor::new(over_cap.as_slice());
    match with_seekable_zip_parts_fail_closed(&mut cursor, over_cap.len() as u64, |_, _| ()) {
        Err(ZipSeekError::OverCap(why)) => {
            assert!(
                why.contains("directory-state memo cap"),
                "unexpected fail-closed seekable error: {why}"
            );
        }
        other => {
            panic!("expected fail-closed ZipSeekError::OverCap past the memo cap, got {other:?}")
        }
    }
    let mut cursor = std::io::Cursor::new(over_cap.as_slice());
    match inspect_seekable_zip_fail_closed(
        &mut cursor,
        over_cap.len() as u64,
        |_, _| -> Result<bool, ()> { Ok(false) },
        |_| false,
    ) {
        Err(ZipSeekError::OverCap(why)) => {
            assert!(
                why.contains("directory-state memo cap"),
                "unexpected inspected seekable error: {why}"
            );
        }
        other => panic!(
            "expected inspected fail-closed ZipSeekError::OverCap past the memo cap, got {other:?}"
        ),
    }
}
