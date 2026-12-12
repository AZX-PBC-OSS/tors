//! Format-neutral ZIP container mechanics: the end-of-directory ladder, the
//! central-directory record walk, local-header data offsets, and bounded part
//! inflation. Nothing here speaks a document type or an engine type; the
//! documents lane's `zip` submodule layers container classification and the
//! user-facing refusals on top.
//!
//! The audited entry points are `pub(crate)` because the documents tests drive
//! this machinery directly; nothing outside the crate can reach them.

use std::collections::{HashMap, HashSet};

/// The zip record signatures the audit walks: local file header, central
/// directory record, the two end-of-directory records (zip32 and the
/// zip64 locator/record pair).
pub(crate) const ZIP_LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
pub(crate) const ZIP_CENTRAL_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
pub(crate) const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
pub(crate) const ZIP64_LOCATOR_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x07];
pub(crate) const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];

/// Little-endian field reads, bounds-checked: a truncated record is
/// `None`, never a panic (the audit runs on attacker-shaped bytes).
pub(crate) fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let window = bytes.get(at..end)?;
    Some(u16::from_le_bytes([window[0], window[1]]))
}

pub(crate) fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let window = bytes.get(at..end)?;
    Some(u32::from_le_bytes([
        window[0], window[1], window[2], window[3],
    ]))
}

pub(crate) fn le64(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    let window = bytes.get(at..end)?;
    Some(u64::from_le_bytes(window.try_into().ok()?))
}

/// The [MS-CFB] OLE compound-file signature: the legacy office container
/// (doc/ppt, and Excel's legacy `xls` inside the Excel kind). One
/// constant, shared by the documents lane's reported-name choice and its
/// oxide-lane engine choice, so the two can never disagree about which
/// container the bytes are.
pub(crate) const OLE_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

pub(crate) fn is_ole_container(bytes: &[u8]) -> bool {
    bytes.starts_with(&OLE_MAGIC)
}

/// Why a container's parts could not be audited. The documents lane maps each
/// variant onto its own user-facing refusal text; nothing in this module
/// chooses that wording.
#[derive(Debug)]
pub(crate) enum ZipAuditError {
    /// A part's declared uncompressed size, summed across the parts already
    /// seen, passes the ceiling.
    DeclaredTotal {
        part: Vec<u8>,
        part_declared: u64,
        declared_total: u64,
        ceiling: u64,
    },
    /// The parts inflate past the ceiling although their declared sizes stayed
    /// under it.
    InflatedTotal { ceiling: u64, declared_total: u64 },
    /// The container's central directory does not resolve.
    DirectoryUnparsed { why: String },
    /// An encrypted part: the audit cannot bound what it inflates.
    EncryptedPart { part: Vec<u8> },
    /// A part names a local header position the audit cannot address.
    UnaddressableHeader { part: Vec<u8> },
    /// A part's local header does not parse: the inflated bytes cannot be
    /// located.
    UnreadableLocalHeader { part: Vec<u8> },
    /// A part names a compression method this audit cannot bound.
    UnsupportedCompressionMethod { part: Vec<u8>, method: u16 },
}

impl ZipAuditError {
    fn unparsed(why: impl Into<String>) -> Self {
        ZipAuditError::DirectoryUnparsed { why: why.into() }
    }
}

/// Bound the total bytes a ZIP container's parts may inflate to, refusing past
/// `ceiling`.
///
/// The audit parses the ZIP central directory directly rather than pulling in
/// the `zip` crate as a direct dependency (it is in the lockfile only as a
/// transitive dependency of `anydoc` and `office_oxide`, and the audit needs
/// only four record layouts rather than an archive API). It runs in two stages:
///
/// 1. The **declared pass** sums every entry's declared uncompressed size and
///    refuses past `ceiling` without inflating a byte, rejecting honest
///    over-ceiling multi-part containers in sub-millisecond time before
///    parsing.
/// 2. The **actual pass** does not trust declared sizes (they are
///    attacker-controlled): it re-inflates every part under a hard
///    `take(remaining + 1)`, where `remaining` is what earlier parts left of
///    `ceiling`, counts bytes through a 64 KiB scratch buffer without
///    materializing any part in memory, and refuses once the running sum
///    passes `ceiling`.
///
/// The audit reads the exact spans the ZIP reader consumes: compressed data is
/// located through each entry's local file header (whose name and extra
/// lengths can differ from the central record's), sized by the central
/// directory's compressed size, and rebased by the same prepend delta the
/// reader computes when locating the first central-directory signature.
/// Directory resolution mirrors the `zip` 8.6 reader's ladder field for field,
/// including two non-obvious choices: record counts come from the EOCD's
/// on-this-disk field (with total-entries driving only the empty-archive early
/// accept and the ZIP64 sentinel trigger), and a parseable ZIP64 locator puts
/// the candidate on a hard ZIP64 branch with no ZIP32 fallback. Both were
/// observed as live bypasses (1 total against 5 on-this-disk, and 0 total
/// against 2 with a directory planted after the EOCD) before this mirror
/// existed. Where acceptance rules could still diverge (such as a known extra
/// field whose payload parser rejects a record), the union closes the gap:
/// every resolving EOCD candidate has its records audited, so a reader falling
/// back to an earlier signature lands on already-bounded records. Any ZIP
/// signature that fails to resolve is refused rather than skipped.
///
/// Bytes that carry no end-of-directory signature at all are not a ZIP: there
/// is no directory to audit and nothing this path could inflate, so `Ok`.
/// Legacy OLE/CFB containers have no ZIP directory and must be skipped by the
/// caller (via [`is_ole_container`]) before calling `audit_container_within`.
pub(crate) fn audit_container_within(bytes: &[u8], ceiling: u64) -> Result<(), ZipAuditError> {
    let Some(parts) = zip_parts(bytes)? else {
        return Ok(());
    };
    let mut declared_total: u64 = 0;
    for part in &parts {
        declared_total = declared_total.saturating_add(part.uncompressed_size);
        if declared_total > ceiling {
            return Err(ZipAuditError::DeclaredTotal {
                part: part.name.to_vec(),
                part_declared: part.uncompressed_size,
                declared_total,
                ceiling,
            });
        }
    }
    let mut inflated_total: u64 = 0;
    for part in &parts {
        let remaining = ceiling.saturating_sub(inflated_total);
        inflated_total =
            inflated_total.saturating_add(part_inflated_bytes(bytes, part, remaining)?);
        if inflated_total > ceiling {
            return Err(ZipAuditError::InflatedTotal {
                ceiling,
                declared_total,
            });
        }
    }
    Ok(())
}

/// One central-directory entry, the fields the audit and bounded sniffer
/// consume. `name` borrows directly from the archive bytes (decoded lossily
/// only on error paths); `header_start` is the LOCAL header's position after
/// the prepend rebase.
pub(crate) struct ZipPart<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) method: u16,
    pub(crate) encrypted: bool,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    pub(crate) header_start: u64,
}

/// Per-`(base, delta)` memo for EOCD resolution: remembers the largest record
/// count already fully parsed (so duplicate/subsumed EOCD records skip in
/// O(1) without re-walking or amplifying memory) and the earliest 1-based
/// record index where parsing failed (so identical failing candidates skip in
/// O(1)).
#[derive(Default)]
struct DirState {
    parsed_max: u64,
    failed_at: Option<u64>,
}

/// Cumulative central-directory record walk ceiling across distinct EOCD
/// candidates: every physical record occupies at least 46 bytes, so legitimate
/// containers (even with embedded archives stored inside them) fit within
/// 1x `bytes.len() / 46`; 2x with a 1,024-record floor leaves headroom for a
/// genuine fallback candidate while refusing O(K × R) overlapping or
/// varying-delta amplification fail-closed.
fn max_audited_cd_records(len: usize) -> u64 {
    ((len / 46) as u64).saturating_mul(2).max(1024)
}

/// Every distinct central-directory entry the reader could resolve, or `None`
/// when the bytes carry no end-of-central-directory signature at all (not a
/// zip: office_oxide's own error paths stand, and they cannot inflate
/// anything). Zip signatures that never resolve to a valid directory are
/// an `Err`: the reader's directory search (its retry ladder, prepend
/// handling, zip64 fallbacks) accepts strictly more shapes than this
/// parse, and a container it can open while the audit cannot is the
/// evasion shape. Candidates are tried last-first, the reader's own
/// backward order, but not first-wins: the records of EVERY candidate
/// that resolves (under [`resolve_eocd`], the reader's own acceptance
/// rules) are unioned and deduplicated by `(cd_record_offset, delta)` so
/// duplicated EOCD records cannot amplify memory (`O(K × R)`) or re-inflate
/// the same central-directory record twice, while two distinct records in one
/// directory sharing a single local header keep distinct offsets and are both
/// audited. Cumulative record walks across non-subsumed candidates are bounded
/// by [`max_audited_cd_records`] and fail closed if exceeded.
pub(crate) fn zip_parts(bytes: &[u8]) -> Result<Option<Vec<ZipPart<'_>>>, ZipAuditError> {
    zip_parts_with_index(EocdScanIndex::new(bytes, 0))
}

pub(crate) fn zip_parts_with_index<'a>(
    mut index: EocdScanIndex<'a>,
) -> Result<Option<Vec<ZipPart<'a>>>, ZipAuditError> {
    let bytes = index.bytes;
    let unauditable = ZipAuditError::unparsed;
    let max_total_records = max_audited_cd_records(bytes.len());
    let mut walked_records: u64 = 0;
    let mut saw_signature = false;
    let mut resolved_any = false;
    let mut union: Vec<ZipPart<'_>> = Vec::new();
    let mut seen_dirs: HashMap<(usize, u64), DirState> = HashMap::new();
    let mut seen_parts: HashSet<(usize, u64)> = HashSet::new();
    let mut scratch: Vec<(usize, ZipPart<'_>)> = Vec::new();
    // Candidates by backward scan on the signature's last byte (the rare
    // one: memchr's search over the reader's own whole-file range);
    // `probe` shrinks past each hit so earlier signatures surface next.
    let mut probe = bytes.len();
    while let Some(hit) = memchr::memrchr(0x06, &bytes[..probe]) {
        probe = hit;
        let Some(pos) = hit.checked_sub(3) else { break };
        if !bytes[pos..=hit].starts_with(&ZIP_EOCD_SIG) {
            continue;
        }
        saw_signature = true;
        let Some(found) = (match resolve_eocd(&mut index, pos) {
            Ok(found) => found,
            Err(EocdIndexError::LimitExceeded) => {
                return Err(unauditable(
                    "end-of-directory candidates exceed this lane's signature-index budget",
                ));
            }
            Err(EocdIndexError::OutOfMemory) => {
                return Err(unauditable(
                    "insufficient memory to build this lane's end-of-directory signature index",
                ));
            }
        }) else {
            // The reader rejects this candidate (its disks, its comment,
            // its zip64 follow-ups) and tries an earlier signature: so
            // does this scan. Rejection is never silent acceptance of the
            // remaining bytes; the union below still covers every earlier
            // candidate that resolves.
            continue;
        };
        let ResolvedEocd {
            records,
            base,
            delta,
        } = found;
        if records == 0 {
            // An empty directory contributes nothing; the reader's own
            // missing-part error stands for the candidate it picks.
            resolved_any = true;
            continue;
        }
        let Some(base) = usize::try_from(base).ok() else {
            continue;
        };
        // A record needs at least its 46 fixed bytes: an entry count the
        // span between the directory's first record and the end of file
        // cannot physically hold is forged, and walking it is waste (the
        // reader's own sequential walk would die the same way, rejecting
        // the candidate).
        if records.saturating_mul(46) > bytes.len().saturating_sub(base) as u64 {
            continue;
        }
        if let Some(state) = seen_dirs.get(&(base, delta)) {
            if records <= state.parsed_max {
                resolved_any = true;
                continue;
            }
            if state.failed_at.is_some_and(|at| records >= at) {
                continue;
            }
        }
        scratch.clear();
        let mut at = base;
        let mut failed_at: Option<u64> = None;
        for idx in 0..records {
            walked_records = walked_records.saturating_add(1);
            if walked_records > max_total_records {
                return Err(unauditable(
                    "end-of-directory candidates exceed this lane's central-directory audit budget",
                ));
            }
            match parse_cd_record(bytes, at, bytes.len(), delta) {
                Some((next, part)) => {
                    scratch.push((at, part));
                    at = next;
                }
                None => {
                    failed_at = Some(idx + 1);
                    break;
                }
            }
        }
        let state = seen_dirs.entry((base, delta)).or_default();
        if let Some(at_idx) = failed_at {
            state.failed_at = Some(state.failed_at.map_or(at_idx, |prev| prev.min(at_idx)));
            continue;
        }
        // Only a candidate whose records fully parse counts as resolved:
        // one whose walk dies mid-record is a candidate the reader's own
        // walk rejects the same way, so neither side ever reads a partial
        // take.
        state.parsed_max = state.parsed_max.max(records);
        resolved_any = true;
        for (record_offset, part) in scratch.drain(..) {
            if seen_parts.insert((record_offset, delta)) {
                union.push(part);
            }
        }
    }
    if !saw_signature {
        return Ok(None);
    }
    if resolved_any {
        Ok(Some(union))
    } else {
        Err(unauditable(
            "no end-of-directory candidate resolved to a central directory",
        ))
    }
}

/// The bytes one ZIP directory walk may read, with the offset those bytes sit
/// at in the input they came from.
///
/// The whole-input callers (`zip_parts`, the bounded sniffer) pass the
/// input itself at base zero, so a declared archive offset is already its own
/// buffer index. The late-container sniffer passes a bounded TAIL window of
/// a file whose central directory lies past the sniff prefix: `base` is that
/// window's offset, so a declared offset translates into the window with one
/// subtraction, and a container whose directory starts BEFORE the window is a
/// candidate this walk cannot see (nothing resolves there: the safe
/// direction, since an unresolved container keeps the conservative ceiling).
pub(crate) struct ZipWindow<'a> {
    pub(crate) bytes: &'a [u8],
    pub(crate) base: u64,
}

impl<'a> ZipWindow<'a> {
    /// The whole input, at base zero.
    pub(crate) fn whole(bytes: &'a [u8]) -> Self {
        Self { bytes, base: 0 }
    }
}

/// Match `zip::ZipArchive`'s first-accepting EOCD resolution under strict
/// entry-count and record-walk bounds so sniffing never materializes an
/// unbounded directory table.
pub(crate) fn first_eocd_zip_parts(window: ZipWindow<'_>) -> Option<Vec<ZipPart<'_>>> {
    first_eocd_zip_parts_with_index(EocdScanIndex::new(window.bytes, window.base))
}

pub(crate) fn first_eocd_zip_parts_with_index<'a>(
    mut index: EocdScanIndex<'a>,
) -> Option<Vec<ZipPart<'a>>> {
    const SNIFF_MAX_ZIP_ENTRIES: u64 = 100_000;
    let bytes = index.bytes;
    let max_total_records = max_audited_cd_records(bytes.len());
    let mut walked_records: u64 = 0;
    let mut seen_dirs: HashMap<(usize, u64), DirState> = HashMap::new();
    let mut scratch: Vec<ZipPart<'_>> = Vec::new();
    let mut probe = bytes.len();
    while let Some(hit) = memchr::memrchr(0x06, &bytes[..probe]) {
        probe = hit;
        let Some(pos) = hit.checked_sub(3) else { break };
        if !bytes[pos..=hit].starts_with(&ZIP_EOCD_SIG) {
            continue;
        }
        let Some(ResolvedEocd {
            records,
            base,
            delta,
        }) = (match resolve_eocd(&mut index, pos) {
            Ok(found) => found,
            Err(_) => return None,
        })
        else {
            continue;
        };
        if records == 0 {
            return Some(Vec::new());
        }
        if records > SNIFF_MAX_ZIP_ENTRIES {
            return None;
        }
        let Some(base) = usize::try_from(base).ok() else {
            continue;
        };
        if records.saturating_mul(46) > bytes.len().saturating_sub(base) as u64 {
            continue;
        }
        if seen_dirs
            .get(&(base, delta))
            .is_some_and(|state| state.failed_at.is_some_and(|at| records >= at))
        {
            continue;
        }
        scratch.clear();
        let mut at = base;
        let mut failed_at: Option<u64> = None;
        for idx in 0..records {
            walked_records = walked_records.saturating_add(1);
            if walked_records > max_total_records {
                return None;
            }
            match parse_cd_record(bytes, at, bytes.len(), delta) {
                Some((next, part)) => {
                    scratch.push(part);
                    at = next;
                }
                None => {
                    failed_at = Some(idx + 1);
                    break;
                }
            }
        }
        if let Some(at_idx) = failed_at {
            let state = seen_dirs.entry((base, delta)).or_default();
            state.failed_at = Some(state.failed_at.map_or(at_idx, |prev| prev.min(at_idx)));
            continue;
        }
        return Some(scratch);
    }
    None
}

/// One end-of-directory candidate, resolved the way the reader resolves
/// it: `None` (from [`resolve_eocd`]) is a candidate the reader itself
/// rejects (and so retries an earlier signature; this scan does the
/// same), and the struct carries the three numbers the reader's
/// directory walk is fully determined by: how many records it reads,
/// where the first one sits, and the prepend delta it adds to every
/// record's local-header offset.
pub(crate) struct ResolvedEocd {
    pub(crate) records: u64,
    pub(crate) base: u64,
    pub(crate) delta: u64,
}

pub(crate) const CENTRAL_SIG_STRIDE: usize = 1024;
const MAX_CENTRAL_INDEX_ENTRIES: usize = 262_144; // 2 MiB of usize on 64-bit
const MAX_ZIP64_INDEX_ENTRIES: usize = 65_536;

/// Budget or allocation failure while constructing a bounded [`EocdScanIndex`]
/// fallback table. Callers fail closed ([`zip_parts`] returns an unauditable
/// error; [`first_eocd_zip_parts`] returns `None`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum EocdIndexError {
    OutOfMemory,
    LimitExceeded,
}

/// Request-local bounded lazy signature index: one per [`zip_parts`] /
/// [`first_eocd_zip_parts`] call, shared by every end-of-directory
/// candidate that call resolves.
///
/// Every candidate asks the buffer the same two questions — where the
/// central directory's records start, and which zip64 end record a locator
/// names — and answering either by rescanning the whole buffer per
/// candidate made a signature-flooded archive Theta(K x N).
///
/// Both lookups stay zero-allocation while their cumulative direct SIMD
/// scans remain below `bytes.len()`, so normal ZIP32/ZIP64 archives,
/// single-prepended archives, single-decoy inputs, and dense-hit multi-decoy
/// inputs allocate nothing. Only once direct scans spend `bytes.len()` bytes
/// does a lookup build its bounded fallback index once in O(N) time with
/// fallible allocation:
/// - ZIP32 fallback (`sparse_central_sigs`): stride-spaced central-signature
///   offsets hard-capped at `MAX_CENTRAL_INDEX_ENTRIES` (<= 2 MiB entry payload
///   on 64-bit), answering every query exactly in O(log M + stride) time.
/// - ZIP64 (`zip64_first_match`): first matching record per valid ZIP64
///   locator hard-capped at `MAX_ZIP64_INDEX_ENTRIES` (~2 MiB on 64-bit),
///   answering every query in O(1) time.
pub(crate) struct EocdScanIndex<'a> {
    pub(crate) bytes: &'a [u8],
    /// The offset `bytes` sits at in the input (zero for a whole-input walk).
    /// Declared archive offsets are input-absolute, so the three sites that
    /// compare one against a buffer position subtract this first; a declared
    /// offset before `bytes` belongs to a candidate this walk cannot see.
    pub(crate) base: u64,
    /// Cumulative bytes scanned directly by [`Self::locate_cd_base`] before
    /// constructing `sparse_central_sigs`.
    pub(crate) direct_central_scan_bytes: usize,
    /// Stride-spaced `PK\x01\x02` offsets `(stride, sigs)`, ascending, hard-
    /// capped at [`MAX_CENTRAL_INDEX_ENTRIES`].
    pub(crate) sparse_central_sigs: Option<(usize, Vec<usize>)>,
    /// Cumulative bytes scanned directly by [`Self::first_zip64_record`]
    /// before constructing `zip64_first_match`.
    pub(crate) direct_zip64_scan_bytes: usize,
    /// First matching `PK\x06\x06` record offset per valid ZIP64 locator
    /// offset, hard-capped at [`MAX_ZIP64_INDEX_ENTRIES`].
    pub(crate) zip64_first_match: Option<HashMap<usize, usize>>,
    #[cfg(test)]
    pub(crate) max_zip64_entries: usize,
}

impl<'a> EocdScanIndex<'a> {
    pub(crate) fn new(bytes: &'a [u8], base: u64) -> Self {
        Self {
            bytes,
            base,
            direct_central_scan_bytes: 0,
            sparse_central_sigs: None,
            direct_zip64_scan_bytes: 0,
            zip64_first_match: None,
            #[cfg(test)]
            max_zip64_entries: MAX_ZIP64_INDEX_ENTRIES,
        }
    }

    fn max_zip64_entries(&self) -> usize {
        #[cfg(test)]
        {
            self.max_zip64_entries
        }
        #[cfg(not(test))]
        {
            MAX_ZIP64_INDEX_ENTRIES
        }
    }

    /// Where the central directory's records actually start. `stated` is the
    /// declared offset ALREADY translated into this walk's buffer coordinates
    /// ([`resolve_zip32`] does that subtraction). The common
    /// case is the declared offset itself, checked directly and without the
    /// table (the direct check is not bounded by `limit`: a declared offset
    /// one byte before the end record still wins here, as it always has). A
    /// prepended container (the reader's prepend handling) moved the
    /// records together, so the fallback is the reader's own move: the first
    /// central-directory signature from the declared offset up to `limit`
    /// that fits wholly before it, and every local offset shifts by the same
    /// delta.
    pub(crate) fn locate_cd_base(
        &mut self,
        stated: usize,
        limit: usize,
    ) -> Result<Option<usize>, EocdIndexError> {
        let sig_len = ZIP_CENTRAL_SIG.len();
        let Some(stated_end) = stated.checked_add(sig_len) else {
            return Ok(None);
        };
        let Some(head) = self.bytes.get(stated..stated_end) else {
            return Ok(None);
        };
        if head.starts_with(&ZIP_CENTRAL_SIG) {
            return Ok(Some(stated));
        }
        let Some(window) = self.bytes.get(stated..limit) else {
            return Ok(None);
        };
        if window.len() < sig_len {
            return Ok(None);
        }
        if self.sparse_central_sigs.is_none() && self.direct_central_scan_bytes < self.bytes.len() {
            return match memchr::memmem::find(window, &ZIP_CENTRAL_SIG) {
                Some(rel) => {
                    self.direct_central_scan_bytes = self
                        .direct_central_scan_bytes
                        .saturating_add(rel.saturating_add(sig_len));
                    Ok(Some(stated + rel))
                }
                None => {
                    self.direct_central_scan_bytes =
                        self.direct_central_scan_bytes.saturating_add(window.len());
                    Ok(None)
                }
            };
        }
        if self.sparse_central_sigs.is_none() {
            self.build_sparse_central_sigs()?;
        }
        let (stride, sigs) = self
            .sparse_central_sigs
            .as_ref()
            .expect("sparse_central_sigs initialized above");
        let stride = *stride;
        let idx = sigs.partition_point(|&sig| sig < stated);
        if idx > 0 {
            let prev = sigs[idx - 1];
            // Any skipped signature s in (prev, prev + stride) ends at
            // s + sig_len <= prev + stride + sig_len - 1.
            let window_end = prev
                .saturating_add(stride)
                .saturating_add(sig_len - 1)
                .min(limit);
            if stated.saturating_add(sig_len) <= window_end
                && let Some(rel) =
                    memchr::memmem::find(&self.bytes[stated..window_end], &ZIP_CENTRAL_SIG)
            {
                return Ok(Some(stated + rel));
            }
        }
        Ok(sigs
            .get(idx)
            .copied()
            .filter(|&hit| hit.saturating_add(sig_len) <= limit))
    }

    fn build_sparse_central_sigs(&mut self) -> Result<(), EocdIndexError> {
        let stride = self
            .bytes
            .len()
            .div_ceil(MAX_CENTRAL_INDEX_ENTRIES)
            .max(CENTRAL_SIG_STRIDE);
        let mut sigs: Vec<usize> = Vec::new();
        let mut pos = 0usize;
        while pos < self.bytes.len() {
            let Some(rel) = memchr::memmem::find(&self.bytes[pos..], &ZIP_CENTRAL_SIG) else {
                break;
            };
            let sig = pos + rel;
            sigs.try_reserve(1)
                .map_err(|_| EocdIndexError::OutOfMemory)?;
            sigs.push(sig);
            pos = sig.saturating_add(stride);
        }
        self.sparse_central_sigs = Some((stride, sigs));
        Ok(())
    }

    /// The first zip64 end record at or after `declared_start` before
    /// `locator` that satisfies [`zip64_record_matches_locator`] for this
    /// locator and its `locator_disk`.
    ///
    /// A record that matches here but fails its own disk/count consistency
    /// checks in [`resolve_zip64`] hard-rejects the whole candidate without
    /// continuing to later records, so storing only the first matching record
    /// per valid locator is exact.
    fn first_zip64_record(
        &mut self,
        locator: usize,
        declared_start: usize,
        locator_disk: u32,
    ) -> Result<Option<usize>, EocdIndexError> {
        if self.zip64_first_match.is_none() && self.direct_zip64_scan_bytes < self.bytes.len() {
            let Some(window) = self.bytes.get(declared_start..locator) else {
                return Ok(None);
            };
            for rel in memchr::memmem::find_iter(window, &ZIP64_EOCD_SIG) {
                let record = declared_start + rel;
                if zip64_record_matches_locator(
                    self.bytes,
                    self.base,
                    record,
                    locator,
                    locator_disk,
                ) {
                    self.direct_zip64_scan_bytes = self
                        .direct_zip64_scan_bytes
                        .saturating_add(rel.saturating_add(ZIP64_EOCD_SIG.len()));
                    return Ok(Some(record));
                }
            }
            self.direct_zip64_scan_bytes =
                self.direct_zip64_scan_bytes.saturating_add(window.len());
            return Ok(None);
        }
        if self.zip64_first_match.is_none() {
            self.build_zip64_first_match()?;
        }
        Ok(self
            .zip64_first_match
            .as_ref()
            .and_then(|map| map.get(&locator).copied()))
    }

    fn build_zip64_first_match(&mut self) -> Result<(), EocdIndexError> {
        let bytes = self.bytes;
        let base = self.base;
        let max_entries = self.max_zip64_entries();
        let mut map: HashMap<usize, usize> = HashMap::new();
        for record in memchr::memmem::find_iter(bytes, &ZIP64_EOCD_SIG) {
            let Some(record_size) = le64(bytes, record + 4) else {
                continue;
            };
            if record_size < 40 {
                continue;
            }
            let Some(expected_locator) = (record as u64)
                .checked_add(12)
                .and_then(|v| v.checked_add(record_size))
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
            if expected_locator > bytes.len() || map.contains_key(&expected_locator) {
                continue;
            }
            let Some(eocd_pos) = expected_locator.checked_add(20) else {
                continue;
            };
            let Some(ParsedEocd::Zip64 {
                locator,
                locator_disk,
                declared_start,
            }) = parse_eocd_candidate(bytes, base, eocd_pos)
            else {
                continue;
            };
            debug_assert_eq!(locator, expected_locator);
            if record < declared_start {
                continue;
            }
            if !zip64_record_matches_locator(bytes, base, record, locator, locator_disk) {
                continue;
            }
            if map.len() >= max_entries {
                return Err(EocdIndexError::LimitExceeded);
            }
            map.try_reserve(1)
                .map_err(|_| EocdIndexError::OutOfMemory)?;
            map.insert(locator, record);
        }
        self.zip64_first_match = Some(map);
        Ok(())
    }
}

/// Whether a `PK\x06\x06` record at `record` satisfies every per-position
/// acceptance check for `locator` and `locator_disk` (a failed check here
/// skips only this position and continues the forward search).
///
/// The record's own disk/count consistency (`disk != disk_with ||
/// on_this_disk > count`) is deliberately NOT checked here: those checks
/// hard-reject the entire candidate in [`resolve_zip64`].
fn zip64_record_matches_locator(
    bytes: &[u8],
    base: u64,
    record: usize,
    locator: usize,
    locator_disk: u32,
) -> bool {
    let Some(record_size) = le64(bytes, record + 4) else {
        return false;
    };
    if record_size < 40 {
        return false;
    }
    let Some(expected_locator) = (record as u64)
        .checked_add(12)
        .and_then(|v| v.checked_add(record_size))
    else {
        return false;
    };
    if expected_locator != locator as u64 {
        return false;
    }
    // The fixed 56 bytes plus any extensible tail past the 44-byte minimum
    // must fit before the end of file: the reader reads them off the
    // whole-file cursor.
    let Some(tail) = usize::try_from(record_size.saturating_sub(44)).ok() else {
        return false;
    };
    let Some(record_end) = record.checked_add(56).and_then(|end| end.checked_add(tail)) else {
        return false;
    };
    if record_end > bytes.len() {
        return false;
    }
    let Some(disk_with) = le32(bytes, record + 20) else {
        return false;
    };
    if disk_with != locator_disk {
        return false;
    }
    // The directory has to fit before the record (the record is a buffer
    // position, the declared directory offset is input-absolute).
    let Some(count) = le64(bytes, record + 32) else {
        return false;
    };
    let Some(cd_offset) = le64(bytes, record + 48) else {
        return false;
    };
    (record as u64).saturating_add(base) >= count.saturating_mul(46).saturating_add(cd_offset)
}

/// Dispatch outcome of [`parse_eocd_candidate`]: either the zip32 ladder or the
/// hard zip64 ladder with its locator already validated in buffer coordinates.
enum ParsedEocd {
    Zip32 {
        on_this_disk: u64,
        total: u64,
        cd_offset: u64,
    },
    Zip64 {
        locator: usize,
        locator_disk: u32,
        declared_start: usize,
    },
}

/// Parse the fixed EOCD candidate at `eocd_pos` and apply the shared
/// candidate- and locator-level acceptance checks in window coordinates
/// (`base`).
///
/// Both [`resolve_eocd`] and [`EocdScanIndex::build_zip64_first_match`] call
/// this helper so the direct and indexed paths share one acceptance gate.
/// A zip64-capped candidate whose parseable locator fails `disks <= 1` or
/// `declared_start < locator` returns `None` (hard rejection, no zip32
/// fallback), matching the reader's ladder.
fn parse_eocd_candidate(bytes: &[u8], base: u64, eocd_pos: usize) -> Option<ParsedEocd> {
    if !bytes
        .get(eocd_pos..eocd_pos.checked_add(ZIP_EOCD_SIG.len())?)?
        .starts_with(&ZIP_EOCD_SIG)
    {
        return None;
    }
    let comment_len = usize::from(le16(bytes, eocd_pos + 20)?);
    let end = eocd_pos.checked_add(22)?.checked_add(comment_len)?;
    if end > bytes.len() {
        return None;
    }
    let disk_num = le16(bytes, eocd_pos + 4)?;
    let cd_disk = le16(bytes, eocd_pos + 6)?;
    if disk_num != cd_disk {
        // multi-disk: the reader's UnsupportedArchive, a candidate rejection
        return None;
    }
    let on_this_disk = u64::from(le16(bytes, eocd_pos + 8)?);
    let total = u64::from(le16(bytes, eocd_pos + 10)?);
    let cd_size = le32(bytes, eocd_pos + 12)?;
    let cd_offset = u64::from(le32(bytes, eocd_pos + 16)?);
    // The reader's may_be_zip64: any one of the three sentinel fields puts
    // the candidate on the zip64 ladder (a locator that fails to parse
    // falls back to these zip32 values, the reader's own behavior).
    let zip64_capped =
        total == u64::from(u16::MAX) || cd_size == u32::MAX || cd_offset == u64::from(u32::MAX);
    if zip64_capped
        && let Some((locator_disk, declared_record, disks)) = read_zip64_locator(bytes, eocd_pos)
    {
        let locator = eocd_pos.checked_sub(20)?;
        if disks > 1 {
            return None;
        }
        let declared_start = usize::try_from(declared_record.checked_sub(base)?).ok()?;
        if declared_start >= locator {
            return None;
        }
        return Some(ParsedEocd::Zip64 {
            locator,
            locator_disk,
            declared_start,
        });
    }
    Some(ParsedEocd::Zip32 {
        on_this_disk,
        total,
        cd_offset,
    })
}

/// Resolve one end-of-directory candidate at `pos` under the reader's own
/// acceptance ladder: the fixed fields must read (a truncated record is
/// rejected), the comment must fit to the end of file (the reader's
/// relaxed rule: it may end early against garbage-after-comment writers,
/// but never run past the end), the two disk fields must agree (the
/// reader's multi-disk refusal), and a zip64-capped record (any of the
/// three sentinel fields) with a parseable locator takes the reader's
/// HARD zip64 branch ([`resolve_zip64`]) with no zip32 fallback. An
/// absent locator leaves the zip32 values, exactly the reader's own
/// fallback, and the zip32 resolution ([`resolve_zip32`]) models the
/// two field choices that are not what the record's names suggest: the
/// record count comes from the on-this-disk field, and a total-entries
/// of zero takes the reader's early accept whose directory starts at the
/// declared offset itself. The two whole-buffer scans this ladder needs
/// come from the caller's [`EocdScanIndex`], built at most once per call
/// after the direct-scan budget is spent.
pub(crate) fn resolve_eocd(
    index: &mut EocdScanIndex<'_>,
    pos: usize,
) -> Result<Option<ResolvedEocd>, EocdIndexError> {
    match parse_eocd_candidate(index.bytes, index.base, pos) {
        None => Ok(None),
        Some(ParsedEocd::Zip32 {
            on_this_disk,
            total,
            cd_offset,
        }) => resolve_zip32(index, pos, on_this_disk, total, cd_offset),
        Some(ParsedEocd::Zip64 {
            locator,
            locator_disk,
            declared_start,
        }) => resolve_zip64(index, locator, locator_disk, declared_start),
    }
}

/// The zip32 resolution, the reader's two paths. A nonzero total takes the
/// search path: the directory cannot start at or after this record, and
/// its first record is the first central signature from the declared
/// offset up to this record ([`EocdScanIndex::locate_cd_base`]; prepended
/// junk moved the real directory forward, and the delta that search
/// computes rebases every local offset).
/// The record count is the on-this-disk field unioned with the total: the
/// reader counts records from the on-this-disk field alone (zip 8.6's
/// CentralDirectoryInfo reads that field, not the total, the divergence
/// this union is written for), and the total is unioned in so the audited
/// set covers either field a future reader might count from. A total of
/// zero takes the reader's early accept instead: no search, the directory
/// is the declared offset itself when that lies past this record (a
/// trailing directory, delta zero, the saturating archive offset the
/// reader computes clamps to zero), and when it does not, the directory
/// would start on this record's own signature, a magic mismatch the
/// reader's record parse rejects the whole candidate for.
///
/// `cd_offset` is the declared (input-absolute) directory offset: it is
/// translated into this walk's buffer coordinates before any comparison, and
/// a directory that starts before the buffer is a candidate this walk cannot
/// see. `delta` is the same shift in either frame, so the local offsets
/// [`parse_cd_record`] rebases stay input-absolute.
fn resolve_zip32(
    index: &mut EocdScanIndex<'_>,
    pos: usize,
    on_this_disk: u64,
    total: u64,
    cd_offset: u64,
) -> Result<Option<ResolvedEocd>, EocdIndexError> {
    let Some(stated) = cd_offset
        .checked_sub(index.base)
        .and_then(|v| usize::try_from(v).ok())
    else {
        return Ok(None);
    };
    if total == 0 {
        if on_this_disk == 0 {
            // The reader's empty archive: zero records walk, whatever the
            // declared offset was, and its missing-part error stands.
            return Ok(Some(ResolvedEocd {
                records: 0,
                base: pos as u64,
                delta: 0,
            }));
        }
        let base = stated.max(pos);
        if base == pos {
            return Ok(None);
        }
        return Ok(Some(ResolvedEocd {
            records: on_this_disk,
            base: base as u64,
            delta: 0,
        }));
    }
    if stated >= pos {
        // the reader's "Invalid CDFH offset in EOCD": the directory cannot
        // start at or after the end record on this path
        return Ok(None);
    }
    let Some(base) = index.locate_cd_base(stated, pos)? else {
        return Ok(None);
    };
    let delta = base as u64 - stated as u64;
    Ok(Some(ResolvedEocd {
        records: on_this_disk.max(total),
        base: base as u64,
        delta,
    }))
}

/// The zip64 end-of-directory locator, 20 bytes before the zip32 end
/// record: its signature and the three fields the reader's hard zip64
/// branch consumes (the disk the directory sits on, the offset of the
/// zip64 end record itself, and the disk count). `None` when the record
/// is missing or mistyped, which is NOT a candidate rejection: the
/// reader's own fallback for an unparseable locator is the zip32 values,
/// and [`resolve_eocd`] does the same.
pub(crate) fn read_zip64_locator(bytes: &[u8], eocd_pos: usize) -> Option<(u32, u64, u32)> {
    let locator = eocd_pos.checked_sub(20)?;
    if !bytes
        .get(locator..locator.checked_add(4)?)?
        .starts_with(&ZIP64_LOCATOR_SIG)
    {
        return None;
    }
    Some((
        le32(bytes, locator + 4)?,
        le64(bytes, locator + 8)?,
        le32(bytes, locator + 16)?,
    ))
}

/// The hard zip64 branch a parseable locator puts the candidate on: the
/// reader searches FORWARD from the locator's declared record offset for
/// the first zip64 end-record signature before the locator (it does not
/// trust the declared offset as the record's position: the delta it
/// computes for the whole archive comes from where the record is FOUND),
/// and every check along the way is a candidate rejection, never a zip32
/// fallback: the record's own size field must equal the distance from
/// the record to the locator, the record's extensible tail must fit
/// before the end of file, the record's disk must be the locator's disk
/// and its two disk fields must agree, the record must sit past
/// `count x 46 + declared directory offset` (the directory has to fit
/// before it), the on-this-disk count cannot exceed the total, and the
/// rebased directory start (`declared offset + delta`) must not wrap.
/// On success the directory is EXACTLY the rebased offset (the zip64
/// path does no first-signature search, unlike the zip32 one), and
/// `delta` rebases every local offset.
///
/// The forward search is [`EocdScanIndex::first_zip64_record`]: either a
/// direct SIMD scan while the direct budget remains, or an O(1) lookup in
/// the bounded first-match-per-locator map. The record's own disk/count
/// hard-rejection checks remain here so a rejecting first match always
/// terminates the candidate.
///
/// Both declared offsets this branch reads (the locator's record offset and
/// the record's directory offset) are input-absolute: each is translated into
/// this walk's buffer coordinates before it meets a buffer position, and one
/// that points before the buffer is a candidate this walk cannot see.
fn resolve_zip64(
    index: &mut EocdScanIndex<'_>,
    locator: usize,
    locator_disk: u32,
    declared_start: usize,
) -> Result<Option<ResolvedEocd>, EocdIndexError> {
    let bytes = index.bytes;
    let window_base = index.base;
    let Some(record) = index.first_zip64_record(locator, declared_start, locator_disk)? else {
        // The locator parsed but no record resolved: the reader rejects the
        // candidate outright: there is no zip32 fallback once the locator is
        // parseable, the divergence the old optional-zip64 enrichment missed.
        return Ok(None);
    };
    // The match is always at or after the declared offset, so the rebase
    // cannot run backwards.
    let delta = record as u64 - declared_start as u64;
    let (Some(disk), Some(disk_with), Some(on_this_disk), Some(count), Some(cd_offset)) = (
        le32(bytes, record + 16),
        le32(bytes, record + 20),
        le64(bytes, record + 24),
        le64(bytes, record + 32),
        le64(bytes, record + 48),
    ) else {
        return Ok(None);
    };
    // CentralDirectoryInfo's and read_central_header's checks: these
    // reject the whole candidate, like the reader's retry ladder.
    if disk != disk_with || on_this_disk > count {
        return Ok(None);
    }
    let Some(base) = cd_offset
        .checked_sub(window_base)
        .and_then(|v| v.checked_add(delta))
    else {
        return Ok(None);
    };
    Ok(Some(ResolvedEocd {
        records: count,
        base,
        delta,
    }))
}

/// One central-directory record: the fields the audit consumes plus the
/// next record's offset (records end before `limit`, the end of the file:
/// the reader reads records sequentially off the whole-file cursor and
/// only the file's end stops them; a record run may cross the end
/// record's own position, and a trailing directory past it is exactly the
/// total-entries-is-zero shape). `delta` is the prepend rebase the reader
/// applies to every local offset. The extra field is walked with the
/// reader's own well-formedness rules ([`zip64_extra`]): a chunk the
/// reader's parse would reject rejects the RECORD, which rejects the
/// whole candidate, never a silent fall-back to the fixed values over
/// bytes the reader would have refused.
fn parse_cd_record<'a>(
    bytes: &'a [u8],
    at: usize,
    limit: usize,
    delta: u64,
) -> Option<(usize, ZipPart<'a>)> {
    let fixed_end = at.checked_add(46)?;
    if fixed_end > limit || !bytes[at..at + 4].starts_with(&ZIP_CENTRAL_SIG) {
        return None;
    }
    let flags = le16(bytes, at + 8)?;
    let method = le16(bytes, at + 10)?;
    let mut compressed_size = le32(bytes, at + 20)? as u64;
    let mut uncompressed_size = le32(bytes, at + 24)? as u64;
    let name_len = le16(bytes, at + 28)? as usize;
    let extra_len = le16(bytes, at + 30)? as usize;
    let comment_len = le16(bytes, at + 32)? as usize;
    let mut header_start = le32(bytes, at + 42)? as u64;
    let name_end = fixed_end.checked_add(name_len)?;
    let extra_end = name_end.checked_add(extra_len)?;
    let record_end = extra_end.checked_add(comment_len)?;
    if record_end > limit {
        return None;
    }
    if let Some(extra) = bytes.get(name_end..extra_end) {
        match zip64_extra(extra, uncompressed_size, compressed_size, header_start) {
            Zip64Extra::Absent => {}
            Zip64Extra::Parsed {
                size,
                compressed,
                header,
            } => {
                uncompressed_size = size;
                compressed_size = compressed;
                header_start = header;
            }
            // A malformed extra field is a record the reader's own parse
            // rejects the whole candidate for: this walk does the same,
            // and the candidate scan moves to an earlier signature.
            Zip64Extra::Malformed => return None,
        }
    }
    let name = bytes.get(fixed_end..name_end)?;
    Some((
        record_end,
        ZipPart {
            name,
            method,
            encrypted: flags & 1 == 1,
            compressed_size,
            uncompressed_size,
            header_start: header_start.checked_add(delta)?,
        },
    ))
}

/// The extra-field ids the reader's own parse knows by number: for these,
/// a chunk whose header or content cannot be read is a parse ERROR (the
/// candidate is rejected), where an unknown id's same bytes are padding
/// the reader skips past.
const KNOWN_EXTRA_IDS: [u16; 7] = [0x0001, 0x000A, 0x5455, 0x6375, 0x7075, 0x9901, 0xA11E];

/// The walk over one record's extra field, mirroring the reader's chunk
/// loop field for field: every chunk's declared length must fit inside
/// the extra field (the reader reads the chunk's content off its cursor
/// and an overrun is a truncation error, not padding); a trailing run of
/// one byte is padding (the reader's field-id read consumes it and stops
/// the loop), while two or three trailing bytes that name a KNOWN id are
/// a header the reader cannot finish (an error), and any other trailing
/// bytes are padding. The zip64 extended-information field (id 0x0001)
/// fills any fixed size field capped at 0xFFFFFFFF, read in the order the
/// reader's own parse fills them (uncompressed, compressed, local
/// offset; a field of 24+ bytes carries all three), and the walk
/// continues past it; the reader parses every remaining chunk too, and
/// any of them can still reject the record. `Malformed` is the reader's
/// parse error; `Absent` leaves the fixed values standing, exactly the
/// reader's behavior when no zip64 field is present; later zip64 fields
/// override earlier ones, as they do in the reader's parse.
enum Zip64Extra {
    Absent,
    Malformed,
    Parsed {
        size: u64,
        compressed: u64,
        header: u64,
    },
}

fn zip64_extra(extra: &[u8], uncompressed: u64, compressed: u64, header_start: u64) -> Zip64Extra {
    let mut probe = 0;
    let mut parsed: Option<(u64, u64, u64)> = None;
    while probe + 4 <= extra.len() {
        let Some(id) = le16(extra, probe) else {
            return Zip64Extra::Malformed;
        };
        let Some(len) = le16(extra, probe + 2) else {
            return Zip64Extra::Malformed;
        };
        let Some(end) = probe
            .checked_add(4)
            .and_then(|at| at.checked_add(len as usize))
        else {
            return Zip64Extra::Malformed;
        };
        if end > extra.len() {
            // the reader reads the chunk's content off its extra-field
            // cursor: an overrun is a truncation error, never padding
            return Zip64Extra::Malformed;
        }
        if id == 0x0001 {
            let body = &extra[probe + 4..end];
            let full = body.len() >= 24;
            let mut at = 0;
            // One field read under the reader's presence rule: `Some(None)`
            // = the rule says stand pat on the fixed value, `None` = the
            // rule says read and the chunk is too short for it (the
            // reader's "ZIP64 extra field truncated" / "wrong length").
            let mut read = |present: bool| -> Option<Option<u64>> {
                if !full && !present {
                    return Some(None);
                }
                let value = le64(body, at)?;
                at += 8;
                Some(Some(value))
            };
            let size = match read(uncompressed == u64::from(u32::MAX)) {
                Some(Some(value)) => value,
                Some(None) => uncompressed,
                None => return Zip64Extra::Malformed,
            };
            let compressed = match read(compressed == u64::from(u32::MAX)) {
                Some(Some(value)) => value,
                Some(None) => compressed,
                None => return Zip64Extra::Malformed,
            };
            let header = match read(header_start == u64::from(u32::MAX)) {
                Some(Some(value)) => value,
                Some(None) => header_start,
                None => return Zip64Extra::Malformed,
            };
            parsed = Some((size, compressed, header));
        }
        probe = end;
    }
    // Two or three trailing bytes: a known id makes the header the reader
    // cannot finish (an error); anything else is padding.
    if extra.len() - probe >= 2
        && let Some(id) = le16(extra, probe)
        && KNOWN_EXTRA_IDS.contains(&id)
    {
        return Zip64Extra::Malformed;
    }
    match parsed {
        Some((size, compressed, header)) => Zip64Extra::Parsed {
            size,
            compressed,
            header,
        },
        None => Zip64Extra::Absent,
    }
}

/// Where a part's compressed bytes begin, relative to its local header: the 30
/// fixed header bytes plus that header's own name and extra-field lengths,
/// which can differ from the central record's and are therefore read from the
/// header itself. `None` when the fixed fields do not read or the bytes there
/// are not a local file header.
fn local_header_data_offset(fixed: &[u8]) -> Option<usize> {
    if !fixed.starts_with(&ZIP_LOCAL_HEADER_SIG) {
        return None;
    }
    let name_len = le16(fixed, 26)? as usize;
    let extra_len = le16(fixed, 28)? as usize;
    30usize.checked_add(name_len)?.checked_add(extra_len)
}

/// Locate a ZIP part's compressed byte span through its local file header.
fn part_compressed_span<'a>(
    bytes: &'a [u8],
    part: &ZipPart<'_>,
) -> Result<&'a [u8], ZipAuditError> {
    if part.encrypted {
        return Err(ZipAuditError::EncryptedPart {
            part: part.name.to_vec(),
        });
    }
    let header =
        usize::try_from(part.header_start).map_err(|_| ZipAuditError::UnaddressableHeader {
            part: part.name.to_vec(),
        })?;
    let data_start = (|| {
        let fixed = bytes.get(header..header.checked_add(30)?)?;
        header.checked_add(local_header_data_offset(fixed)?)
    })()
    .ok_or_else(|| ZipAuditError::UnreadableLocalHeader {
        part: part.name.to_vec(),
    })?;
    let compressed = usize::try_from(part.compressed_size).unwrap_or(usize::MAX);
    let span_end = data_start.saturating_add(compressed).min(bytes.len());
    Ok(if data_start <= span_end {
        &bytes[data_start..span_end]
    } else {
        &[]
    })
}

/// The bytes one part inflates to, counted (never materialized: the only
/// buffer is a 64 KiB scratch) under a hard
/// `take(remaining + 1)`. `remaining` is what the parts audited before this
/// one left of the ceiling: stopping one byte past it is enough for the
/// caller to refuse, so a container of many parts inflates at most
/// `ceiling + 1` bytes in total instead of `ceiling + 1` per part. The span
/// is the reader's own: data located through the LOCAL header (its
/// name/extra lengths are the ones that matter and can differ from the
/// central record's), sized by the central directory's compressed size,
/// which is what the reader's `find_content` takes its compressed stream
/// to. An entry the audit cannot bound (encrypted, an unsupported
/// compression method: both are reader errors today) is refused here,
/// before it can reach the engine.
pub(crate) fn part_inflated_bytes(
    bytes: &[u8],
    part: &ZipPart<'_>,
    remaining: u64,
) -> Result<u64, ZipAuditError> {
    let span = part_compressed_span(bytes, part)?;
    match part.method {
        // Stored: the inflated bytes are the span.
        0 => Ok(span.len() as u64),
        // Deflated: count the inflate under the remaining budget.
        8 => {
            use std::io::Read as _;
            let decoder = flate2::read::DeflateDecoder::new(span);
            let mut capped = decoder.take(remaining.saturating_add(1));
            let mut scratch = [0u8; 64 * 1024];
            let mut count: u64 = 0;
            loop {
                match capped.read(&mut scratch) {
                    Ok(0) => break,
                    Ok(n) => count += n as u64,
                    // a stream that dies mid-part: the reader's own inflate
                    // dies the same way on the same bytes, so the count so
                    // far is what it could have produced
                    Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            Ok(count)
        }
        _ => Err(ZipAuditError::UnsupportedCompressionMethod {
            part: part.name.to_vec(),
            method: part.method,
        }),
    }
}

/// Outcome of reading a single ZIP metadata part for bounded sniffing.
pub(crate) enum BoundedPart {
    Ok(Vec<u8>),
    ExceedsCap,
    Unreadable,
}

/// Read one stored or deflated ZIP part into memory up to `cap` bytes,
/// stopping at `cap + 1` without trusting declared sizes.
pub(crate) fn read_zip_part_bounded(bytes: &[u8], part: &ZipPart<'_>, cap: usize) -> BoundedPart {
    let Ok(span) = part_compressed_span(bytes, part) else {
        return BoundedPart::Unreadable;
    };
    match part.method {
        0 => {
            if span.len() > cap {
                BoundedPart::ExceedsCap
            } else {
                BoundedPart::Ok(span.to_vec())
            }
        }
        8 => inflate_bounded(flate2::read::DeflateDecoder::new(span), cap),
        _ => BoundedPart::Unreadable,
    }
}

/// [`read_zip_part_bounded`]'s file twin: read one stored or deflated part
/// through its LOCAL header (whose name/extra lengths can differ from the
/// central record's, exactly as [`part_compressed_span`] reads them) by seeking
/// the file the directory came from, into memory up to `cap` bytes and never
/// trusting a declared size. Every unreadable header, encrypted part, or
/// unsupported method is `Unreadable`, the sniff's "this part cannot help"
/// answer.
pub(crate) fn read_zip_part_from_file(
    file: &mut std::fs::File,
    part: &ZipPart<'_>,
    cap: usize,
) -> BoundedPart {
    use std::io::{Read as _, Seek, SeekFrom};
    if part.encrypted {
        return BoundedPart::Unreadable;
    }
    if file.seek(SeekFrom::Start(part.header_start)).is_err() {
        return BoundedPart::Unreadable;
    }
    let mut fixed = [0u8; 30];
    if file.read_exact(&mut fixed).is_err() {
        return BoundedPart::Unreadable;
    }
    let Some(offset) = local_header_data_offset(&fixed) else {
        return BoundedPart::Unreadable;
    };
    let Some(data_start) = part.header_start.checked_add(offset as u64) else {
        return BoundedPart::Unreadable;
    };
    if file.seek(SeekFrom::Start(data_start)).is_err() {
        return BoundedPart::Unreadable;
    }
    match part.method {
        0 => {
            // Stored: the inflated bytes are the compressed span, read
            // through the +1 sentinel that tells an over-cap part apart
            // from one that merely fills the cap exactly.
            let span = part.compressed_size.min(cap as u64 + 1);
            let mut out = Vec::new();
            if file.by_ref().take(span).read_to_end(&mut out).is_err() {
                return BoundedPart::Unreadable;
            }
            if out.len() > cap {
                BoundedPart::ExceedsCap
            } else {
                BoundedPart::Ok(out)
            }
        }
        8 => inflate_bounded(
            flate2::read::DeflateDecoder::new(file.by_ref().take(part.compressed_size)),
            cap,
        ),
        _ => BoundedPart::Unreadable,
    }
}

/// Inflate a deflated ZIP part into memory up to `cap` bytes, stopping at
/// `cap + 1` without trusting declared sizes. `compressed` is the part's
/// compressed stream: a sliced span in memory, a bounded file read otherwise.
fn inflate_bounded<R: std::io::Read>(compressed: R, cap: usize) -> BoundedPart {
    use std::io::Read as _;
    let mut capped = compressed.take((cap as u64).saturating_add(1));
    let mut out = Vec::new();
    let mut scratch = [0u8; 8 * 1024];
    loop {
        match capped.read(&mut scratch) {
            Ok(0) => return BoundedPart::Ok(out),
            Ok(n) => {
                if out.len().saturating_add(n) > cap {
                    return BoundedPart::ExceedsCap;
                }
                out.extend_from_slice(&scratch[..n]);
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return BoundedPart::Unreadable,
        }
    }
}
