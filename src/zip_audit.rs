//! Format-neutral ZIP container mechanics: the end-of-directory ladder, the
//! central-directory record walk, local-header data offsets, and bounded part
//! inflation. Nothing here speaks a document type or an engine type; the
//! documents lane's `zip` submodule layers container classification and the
//! user-facing refusals on top.
//!
//! The audited entry points are `pub(crate)` because the documents tests drive
//! this machinery directly; nothing outside the crate can reach them.

use std::collections::{HashMap, HashSet};

use crate::bounded_io::read_bounded_into;

/// The zip record signatures the audit walks: local file header, central
/// directory record, the two end-of-directory records (zip32 and the
/// zip64 locator/record pair).
pub(crate) const ZIP_LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];
pub(crate) const ZIP_CENTRAL_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
pub(crate) const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
pub(crate) const ZIP_EOCD_MIN_LEN: usize = 22;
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

/// The policy one container audit runs under: the entry count, the per-part
/// and total declared/inflated byte ceilings, and the inflate-ratio heuristic.
///
/// The ceiling trio mirrors `anydoc`'s own package limits and tightens
/// `office_oxide`'s per-part cap, so both lanes get one bounded-package policy;
/// the ratio heuristic adds the early stop the engines'
/// absolute caps cannot give (a 300 MiB bomb stops at 16 MiB instead of at the
/// per-part ceiling).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ZipAuditLimits {
    /// Entries one candidate directory, and the deduplicated union of every
    /// resolved candidate, may hold.
    pub(crate) max_entries: usize,
    /// Declared or actually inflated bytes of one part.
    pub(crate) max_part_bytes: u64,
    /// Declared or actually inflated bytes across every part of the container.
    pub(crate) max_total_bytes: u64,
    /// The inflate-ratio heuristic's multiplier (only applied above
    /// [`Self::inflate_ratio_floor`]).
    pub(crate) max_inflate_ratio: u64,
    /// The inflated size below which the ratio heuristic is not applied, so a
    /// small part's fixed framing overhead cannot trip it.
    pub(crate) inflate_ratio_floor: u64,
}

impl ZipAuditLimits {
    /// The posture both office lanes audit under: `anydoc`'s own caps (100,000
    /// entries, 128 MiB per entry, 512 MiB across entries) plus a 1,000x ratio
    /// above an eighth of the per-part ceiling (the floor `office_oxide`
    /// derives for a 128 MiB part).
    pub(crate) const DEFAULT: Self = Self {
        max_entries: 100_000,
        max_part_bytes: 128 * 1024 * 1024,
        max_total_bytes: 512 * 1024 * 1024,
        max_inflate_ratio: 1_000,
        inflate_ratio_floor: 16 * 1024 * 1024,
    };
}

/// Why a container's parts could not be audited. The documents lane maps each
/// variant onto its own user-facing refusal text; nothing in this module
/// chooses that wording.
#[derive(Debug)]
pub(crate) enum ZipAuditError {
    /// A candidate directory, or the union of every resolved candidate, holds
    /// more entries than the policy allows.
    TooManyEntries { entries: u64, ceiling: usize },
    /// One part declares more uncompressed bytes than the per-part ceiling.
    DeclaredPart {
        part: Vec<u8>,
        part_declared: u64,
        ceiling: u64,
    },
    /// A part's declared uncompressed size, summed across the parts already
    /// seen, passes the total ceiling.
    DeclaredTotal {
        part: Vec<u8>,
        part_declared: u64,
        declared_total: u64,
        ceiling: u64,
    },
    /// One part actually inflates past the per-part ceiling.
    InflatedPart {
        part: Vec<u8>,
        part_inflated: u64,
        ceiling: u64,
    },
    /// The parts inflate past the total ceiling although their declared sizes
    /// stayed under it.
    InflatedTotal { ceiling: u64, declared_total: u64 },
    /// A part's declared sizes claim a ratio the policy does not admit.
    DeclaredRatio {
        part: Vec<u8>,
        declared: u64,
        compressed: u64,
    },
    /// A part inflates past the ratio the compressed bytes it consumed
    /// justify.
    InflatedRatio {
        part: Vec<u8>,
        inflated: u64,
        consumed: u64,
    },
    /// A part's declared compressed span extends past the end of the input:
    /// the bytes the reader would inflate are not all there.
    TruncatedPart { part: Vec<u8> },
    /// A part's local file header disagrees with its central-directory record
    /// on a security-critical field, so the reader and this audit would take
    /// different bytes for the part.
    LocalHeaderMismatch { part: Vec<u8>, field: &'static str },
    /// A part asks for strong encryption, which this audit cannot bound.
    StrongEncryption { part: Vec<u8> },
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

impl std::fmt::Display for ZipAuditError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let part_name = |part: &[u8]| String::from_utf8_lossy(part).into_owned();
        match self {
            Self::TooManyEntries { entries, ceiling } => write!(
                f,
                "the container holds {entries} zip entries, over the {ceiling}-entry ceiling"
            ),
            Self::DeclaredPart {
                part,
                part_declared,
                ceiling,
            } => write!(
                f,
                "part '{}' declares {part_declared} uncompressed bytes, over the {ceiling}-byte per-part ceiling",
                part_name(part)
            ),
            Self::DeclaredTotal {
                part,
                part_declared,
                declared_total,
                ceiling,
            } => write!(
                f,
                "part '{}' declares {part_declared} bytes ({declared_total} total), over the {ceiling}-byte total ceiling",
                part_name(part)
            ),
            Self::InflatedPart {
                part,
                part_inflated,
                ceiling,
            } => write!(
                f,
                "part '{}' inflates to {part_inflated} bytes, over the {ceiling}-byte per-part ceiling",
                part_name(part)
            ),
            Self::InflatedTotal {
                ceiling,
                declared_total,
            } => write!(
                f,
                "the container's parts inflate past the {ceiling}-byte total ceiling while declared sizes sum to {declared_total}"
            ),
            Self::DeclaredRatio {
                part,
                declared,
                compressed,
            } => write!(
                f,
                "part '{}' declares {declared} bytes from {compressed} compressed bytes, past the inflation-ratio limit",
                part_name(part)
            ),
            Self::InflatedRatio {
                part,
                inflated,
                consumed,
            } => write!(
                f,
                "part '{}' inflates to {inflated} bytes from {consumed} compressed bytes, past the inflation-ratio limit",
                part_name(part)
            ),
            Self::TruncatedPart { part } => write!(
                f,
                "part '{}' declares a compressed span past the end of the container",
                part_name(part)
            ),
            Self::LocalHeaderMismatch { part, field } => write!(
                f,
                "part '{}' local file header's {field} disagrees with the central directory",
                part_name(part)
            ),
            Self::StrongEncryption { part } => {
                write!(f, "part '{}' asks for strong encryption", part_name(part))
            }
            Self::DirectoryUnparsed { why } => {
                write!(f, "the container's zip directory did not parse: {why}")
            }
            Self::EncryptedPart { part } => {
                write!(f, "part '{}' is encrypted", part_name(part))
            }
            Self::UnaddressableHeader { part } => write!(
                f,
                "part '{}' names an unaddressable local header",
                part_name(part)
            ),
            Self::UnreadableLocalHeader { part } => write!(
                f,
                "part '{}' has an unreadable local header",
                part_name(part)
            ),
            Self::UnsupportedCompressionMethod { part, method } => write!(
                f,
                "part '{}' names unsupported compression method {method}",
                part_name(part)
            ),
        }
    }
}

/// Bound a ZIP container's resources under `limits`, refusing before either
/// office engine parses it.
///
/// The audit parses the ZIP central directory directly rather than pulling in
/// the `zip` crate as a direct dependency (it is in the lockfile only as a
/// transitive dependency of `anydoc` and `office_oxide`, and the audit needs
/// only four record layouts rather than an archive API). It runs in two stages:
///
/// 1. The **declared pass** checks everything the directory claims without
///    inflating a byte: the entry count, every part's declared size against the
///    per-part ceiling and their sum against the total ceiling, the declared
///    inflate ratio, and the minimal security-critical local-header agreement
///    (signature, name, compression method, encryption flag, and the declared
///    compressed span inside the input). Honest over-ceiling containers are
///    rejected in sub-millisecond time before parsing.
/// 2. The **actual pass** does not trust declared sizes (they are
///    attacker-controlled): it re-inflates every part under a hard
///    `take(remaining + 1)`, where `remaining` is what earlier parts left of
///    the total ceiling, counts bytes through one hoisted 64 KiB scratch
///    buffer without materializing any part in memory, measures the compressed
///    bytes actually consumed, and refuses once the per-part ceiling, the
///    running total, or the inflate ratio is breached.
///
/// The audit reads the exact spans the ZIP reader consumes: compressed data is
/// located through each entry's local file header (whose name and extra
/// lengths can differ from the central record's), sized by the central
/// directory's compressed size, and rebased by the same prepend delta the
/// reader computes when locating the first central-directory signature.
/// Directory resolution mirrors the `zip` 9.9 reader's ladder field for field,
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
/// caller (via [`is_ole_container`]) before calling this.
pub(crate) fn audit_container_with_limits(
    bytes: &[u8],
    limits: &ZipAuditLimits,
) -> Result<(), ZipAuditError> {
    let Some(parts) = zip_parts(bytes, limits.max_entries)? else {
        return Ok(());
    };
    let declared_total = audit_declared_pass(bytes, &parts, limits)?;
    audit_inflated_pass(bytes, &parts, limits, declared_total)
}

/// [`audit_container_with_limits`] against an explicit total-inflate ceiling;
/// every other limit keeps [`ZipAuditLimits::DEFAULT`]. The unit tests drive
/// fixture-scale ceilings through this so the budget arithmetic runs over real
/// containers instead of 512 MiB of inflated bytes.
#[cfg(test)]
pub(crate) fn audit_container_within(bytes: &[u8], ceiling: u64) -> Result<(), ZipAuditError> {
    audit_container_with_limits(
        bytes,
        &ZipAuditLimits {
            max_total_bytes: ceiling,
            ..ZipAuditLimits::DEFAULT
        },
    )
}

/// Whether a part's declared sizes claim a ratio the policy does not admit.
/// Exact boundaries are admitted: the floor itself is exempt, and a part at
/// exactly `max_inflate_ratio` passes.
fn ratio_exceeded(inflated: u64, compressed: u64, limits: &ZipAuditLimits) -> bool {
    inflated > limits.inflate_ratio_floor
        && inflated > compressed.max(1).saturating_mul(limits.max_inflate_ratio)
}

/// The declared pass: everything the directory claims, checked without
/// inflating anything. Returns the declared total the actual pass reports.
fn audit_declared_pass(
    bytes: &[u8],
    parts: &[ZipPart<'_>],
    limits: &ZipAuditLimits,
) -> Result<u64, ZipAuditError> {
    let mut declared_total: u64 = 0;
    for part in parts {
        // The local header is read here so a part the reader would take for a
        // different one is refused before anything inflates, and so a span
        // that runs past the input is named as truncated rather than clamped.
        let header = local_header(bytes, part)?;
        if !matches!(part.method, 0 | 8) {
            return Err(ZipAuditError::UnsupportedCompressionMethod {
                part: part.name.to_vec(),
                method: part.method,
            });
        }
        if part.uncompressed_size > limits.max_part_bytes {
            return Err(ZipAuditError::DeclaredPart {
                part: part.name.to_vec(),
                part_declared: part.uncompressed_size,
                ceiling: limits.max_part_bytes,
            });
        }
        declared_total = declared_total.saturating_add(part.uncompressed_size);
        if declared_total > limits.max_total_bytes {
            return Err(ZipAuditError::DeclaredTotal {
                part: part.name.to_vec(),
                part_declared: part.uncompressed_size,
                declared_total,
                ceiling: limits.max_total_bytes,
            });
        }
        if ratio_exceeded(part.uncompressed_size, part.compressed_size, limits) {
            return Err(ZipAuditError::DeclaredRatio {
                part: part.name.to_vec(),
                declared: part.uncompressed_size,
                compressed: part.compressed_size,
            });
        }
        // The span the reader would inflate must be entirely inside the input.
        compressed_span(bytes, header.data_start, part)?;
    }
    Ok(declared_total)
}

/// The actual pass: re-inflate every part under what the earlier parts left of
/// the total ceiling, checking the per-part ceiling and the inflate ratio from
/// the bytes actually produced and consumed.
fn audit_inflated_pass(
    bytes: &[u8],
    parts: &[ZipPart<'_>],
    limits: &ZipAuditLimits,
    declared_total: u64,
) -> Result<(), ZipAuditError> {
    let mut inflated_total: u64 = 0;
    // One scratch buffer for every part: the count never materializes a part.
    let mut scratch = vec![0u8; 64 * 1024];
    for part in parts {
        let remaining = limits.max_total_bytes.saturating_sub(inflated_total);
        inflated_total = inflated_total.saturating_add(part_inflated_bytes(
            bytes,
            part,
            remaining,
            limits,
            &mut scratch,
        )?);
        if inflated_total > limits.max_total_bytes {
            return Err(ZipAuditError::InflatedTotal {
                ceiling: limits.max_total_bytes,
                declared_total,
            });
        }
    }
    Ok(())
}

/// One part's local file header: cross-checked against the directory record,
/// and reduced to the first offset of its compressed bytes.
pub(crate) struct LocalHeader {
    /// First byte of the part's compressed data.
    pub(crate) data_start: usize,
}

/// Read one part's local file header and verify that it agrees with the
/// directory record on everything a reader would otherwise take from the
/// wrong side: the bytes at `header_start` really are a local file header for
/// this entry's name, compression method, and encryption state.
///
/// Deliberately NOT compared: general-purpose bit 3 (streaming writers leave
/// the local sizes and CRC zero), the local CRC-32, the local compressed and
/// uncompressed sizes, timestamps, and extra fields. Every one of those
/// legitimately differs in containers real writers produce (streaming Office
/// and LibreOffice output, Python's `zipfile`, .NET's `ZipArchive`), and none
/// of them changes which bytes the reader inflates.
pub(crate) fn local_header(bytes: &[u8], part: &ZipPart<'_>) -> Result<LocalHeader, ZipAuditError> {
    if part.strong_encryption {
        return Err(ZipAuditError::StrongEncryption {
            part: part.name.to_vec(),
        });
    }
    if part.encrypted {
        return Err(ZipAuditError::EncryptedPart {
            part: part.name.to_vec(),
        });
    }
    let header =
        usize::try_from(part.header_start).map_err(|_| ZipAuditError::UnaddressableHeader {
            part: part.name.to_vec(),
        })?;
    let unreadable = || ZipAuditError::UnreadableLocalHeader {
        part: part.name.to_vec(),
    };
    let fixed_end = header.checked_add(30).ok_or_else(unreadable)?;
    let fixed = bytes.get(header..fixed_end).ok_or_else(unreadable)?;
    let Some(offset) = local_header_data_offset(fixed) else {
        return Err(unreadable());
    };
    let name_len = le16(fixed, 26).ok_or_else(unreadable)? as usize;
    let name_start = fixed_end;
    let name_end = name_start.checked_add(name_len).ok_or_else(unreadable)?;
    let name = bytes.get(name_start..name_end).ok_or_else(unreadable)?;
    let data_start = header.checked_add(offset).ok_or_else(unreadable)?;
    local_header_matches_part(fixed, name, part)?;
    Ok(LocalHeader { data_start })
}

/// The security-critical fields shared by the in-memory and seekable readers:
/// exact raw name and compression method, no strong encryption, and encryption
/// bit parity with the central directory. Local CRC, sizes, and bit 3 are
/// deliberately absent, exactly as [`local_header`] documents.
fn local_header_matches_part(
    fixed: &[u8],
    name: &[u8],
    part: &ZipPart<'_>,
) -> Result<(), ZipAuditError> {
    if name != part.name {
        return Err(ZipAuditError::LocalHeaderMismatch {
            part: part.name.to_vec(),
            field: "file name",
        });
    }
    let unreadable = || ZipAuditError::UnreadableLocalHeader {
        part: part.name.to_vec(),
    };
    let method = le16(fixed, 8).ok_or_else(unreadable)?;
    if method != part.method {
        return Err(ZipAuditError::LocalHeaderMismatch {
            part: part.name.to_vec(),
            field: "compression method",
        });
    }
    let flags = le16(fixed, 6).ok_or_else(unreadable)?;
    if flags & 0x40 != 0 {
        return Err(ZipAuditError::StrongEncryption {
            part: part.name.to_vec(),
        });
    }
    if (flags & 1 != 0) != part.encrypted {
        return Err(ZipAuditError::LocalHeaderMismatch {
            part: part.name.to_vec(),
            field: "encryption flag",
        });
    }
    Ok(())
}

/// The exact span the reader would inflate for `part`: `compressed_size` bytes
/// from `data_start`, which must lie entirely inside `bytes`. A declared span
/// past the end of the input is a refusal (the reader would read a truncated
/// stream), never a silent clamp.
fn compressed_span<'a>(
    bytes: &'a [u8],
    data_start: usize,
    part: &ZipPart<'_>,
) -> Result<&'a [u8], ZipAuditError> {
    let truncated = || ZipAuditError::TruncatedPart {
        part: part.name.to_vec(),
    };
    let compressed = usize::try_from(part.compressed_size).unwrap_or(usize::MAX);
    let end = data_start.checked_add(compressed).ok_or_else(truncated)?;
    bytes.get(data_start..end).ok_or_else(truncated)
}

/// One central-directory entry, the fields the audit and bounded sniffer
/// consume. `name` borrows directly from the archive bytes (decoded lossily
/// only on error paths); `header_start` is the LOCAL header's position after
/// the prepend rebase.
pub(crate) struct ZipPart<'a> {
    pub(crate) name: &'a [u8],
    pub(crate) method: u16,
    pub(crate) encrypted: bool,
    /// The strong-encryption bit (`0x40`) of the directory record's
    /// general-purpose flags: an encryption this audit cannot bound at all.
    pub(crate) strong_encryption: bool,
    pub(crate) compressed_size: u64,
    pub(crate) uncompressed_size: u64,
    /// The central directory's CRC-32 over the uncompressed bytes. Selected
    /// part readers verify the inflated bytes against this value.
    pub(crate) crc32: u32,
    pub(crate) header_start: u64,
}

/// Per-`(base, delta)` memo entry for EOCD resolution: remembers the largest
/// record count already fully parsed (so duplicate/subsumed EOCD records skip
/// in O(1) without re-walking) and the earliest 1-based record index where
/// parsing failed (so identical failing candidates skip in O(1)).
#[derive(Default)]
pub(crate) struct DirState {
    parsed_max: u64,
    pub(crate) failed_at: Option<u64>,
}

impl DirState {
    pub(crate) fn record_failure(&mut self, at: u64) {
        self.failed_at = Some(self.failed_at.map_or(at, |prev| prev.min(at)));
    }
}

/// The most distinct `(base, delta)` directory states one walk memoizes.
/// Each entry is a key and a [`DirState`]; at this cap the hash table retains
/// under half a MiB on 64-bit, independent of input length or the
/// walked-record budget.
pub(crate) const MAX_DIRECTORY_MEMO_ENTRIES: usize = 4096;

/// Why a bounded directory-state memo refused a new candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DirMemoError {
    CapReached,
    OutOfMemory,
}

impl DirMemoError {
    fn reason(self) -> &'static str {
        match self {
            Self::CapReached => {
                "end-of-directory candidate states exceed this lane's directory-state memo cap"
            }
            Self::OutOfMemory => "insufficient memory to retain this lane's directory-state memo",
        }
    }
}

/// Request-local `(base, delta)` directory-state memo shared by every EOCD
/// walker. Bounded by [`MAX_DIRECTORY_MEMO_ENTRIES`], with fallible allocation
/// for each new entry, so a varying-delta signature flood fails closed instead
/// of retaining memory proportional to the input or walked-record budget.
#[derive(Default)]
struct DirMemo {
    states: HashMap<(u64, u64), DirState>,
}

impl DirMemo {
    fn state_mut(&mut self, key: (u64, u64)) -> Result<&mut DirState, DirMemoError> {
        if !self.states.contains_key(&key) {
            if self.states.len() >= MAX_DIRECTORY_MEMO_ENTRIES {
                return Err(DirMemoError::CapReached);
            }
            self.states
                .try_reserve(1)
                .map_err(|_| DirMemoError::OutOfMemory)?;
        }
        Ok(self.states.entry(key).or_default())
    }

    /// Whether a candidate's walk is already implied by the memo: a record
    /// count no larger than one this key fully parsed, or one that reaches the
    /// same key's earliest recorded failure.
    fn skips(&self, base: u64, delta: u64, records: u64) -> bool {
        self.states.get(&(base, delta)).is_some_and(|state| {
            records <= state.parsed_max || state.failed_at.is_some_and(|at| records >= at)
        })
    }

    fn record_failure(&mut self, base: u64, delta: u64, at: u64) -> Result<(), DirMemoError> {
        self.state_mut((base, delta))?.record_failure(at);
        Ok(())
    }

    fn record_complete(&mut self, base: u64, delta: u64, records: u64) -> Result<(), DirMemoError> {
        let state = self.state_mut((base, delta))?;
        state.parsed_max = state.parsed_max.max(records);
        Ok(())
    }
}

/// Outcome of walking `records` central-directory entries from a candidate base.
enum CdWalkOutcome {
    Complete,
    /// 1-based record count at which parsing failed (`idx + 1`), so a later
    /// candidate with `records >= at` for the same `(base, delta)` fails at or
    /// before its end while any shorter candidate (`records < at`) may still
    /// complete cleanly.
    FailedAt(u64),
    BudgetExhausted,
}

/// Walk `records` sequential central-directory entries starting at `base` in
/// `bytes`, charging each step against `walked_records <= max_total_records`
/// and handing each parsed `(record_offset, part)` to `on_part`.
fn walk_cd_records<'a>(
    bytes: &'a [u8],
    base: usize,
    records: u64,
    delta: u64,
    max_total_records: u64,
    walked_records: &mut u64,
    mut on_part: impl FnMut(usize, ZipPart<'a>),
) -> CdWalkOutcome {
    let mut at = base;
    for idx in 0..records {
        *walked_records = walked_records.saturating_add(1);
        if *walked_records > max_total_records {
            return CdWalkOutcome::BudgetExhausted;
        }
        match parse_cd_record(bytes, at, bytes.len(), delta) {
            Some((next, part)) => {
                on_part(at, part);
                at = next;
            }
            None => return CdWalkOutcome::FailedAt(idx + 1),
        }
    }
    CdWalkOutcome::Complete
}

/// Cumulative central-directory record walk ceiling across distinct EOCD
/// candidates: every physical record occupies at least 46 bytes, so legitimate
/// containers (even with embedded archives stored inside them) fit within
/// 1x `bytes.len() / 46`; 2x with a 1,024-record floor leaves headroom for a
/// genuine fallback candidate while refusing O(K × R) overlapping or
/// varying-delta amplification fail-closed.
pub(crate) fn max_audited_cd_records(len: usize) -> u64 {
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
/// by [`max_audited_cd_records`], and the per-candidate directory-state memo
/// keeps at most [`MAX_DIRECTORY_MEMO_ENTRIES`] entries with fallible
/// allocation; either bound fails closed when crossed.
///
/// `max_entries` bounds both one candidate's record count (checked before its
/// walk) and the deduplicated union (checked as it grows), so a directory that
/// claims more entries than the policy allows is refused before the walk and
/// before the union allocates past the cap.
pub(crate) fn zip_parts(
    bytes: &[u8],
    max_entries: usize,
) -> Result<Option<Vec<ZipPart<'_>>>, ZipAuditError> {
    zip_parts_with_index(EocdScanIndex::new(bytes, 0), max_entries)
}

pub(crate) fn zip_parts_with_index<'a>(
    index: EocdScanIndex<'a>,
    max_entries: usize,
) -> Result<Option<Vec<ZipPart<'a>>>, ZipAuditError> {
    walk_eocd_candidates(index, LadderMode::Union { max_entries })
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

/// The maximum number of central-directory entries the bounded sniffer and
/// seekable directory walk materialize.
pub(crate) const SNIFF_MAX_ZIP_ENTRIES: u64 = 100_000;

/// Match `zip::ZipArchive`'s first-accepting EOCD resolution under strict
/// entry-count and record-walk bounds so sniffing never materializes an
/// unbounded directory table.
pub(crate) fn first_eocd_zip_parts(window: ZipWindow<'_>) -> Option<Vec<ZipPart<'_>>> {
    first_eocd_zip_parts_with_index(EocdScanIndex::new(window.bytes, window.base))
}

/// Resolve a directory for selected-part security reads. Unlike the legacy
/// sniffer, an over-cap candidate closer to EOF refuses the call rather than
/// falling back to an earlier directory that would hide the breach.
pub(crate) fn first_eocd_zip_parts_fail_closed(window: ZipWindow<'_>) -> Option<Vec<ZipPart<'_>>> {
    first_eocd_zip_parts_with_policy(EocdScanIndex::new(window.bytes, window.base), true)
}

pub(crate) fn first_eocd_zip_parts_with_index<'a>(
    index: EocdScanIndex<'a>,
) -> Option<Vec<ZipPart<'a>>> {
    first_eocd_zip_parts_with_policy(index, false)
}

fn first_eocd_zip_parts_with_policy<'a>(
    index: EocdScanIndex<'a>,
    refuse_over_cap: bool,
) -> Option<Vec<ZipPart<'a>>> {
    walk_eocd_candidates(index, LadderMode::First { refuse_over_cap })
        .ok()
        .flatten()
}

/// Which candidate policy the shared in-memory EOCD ladder enforces.
#[derive(Clone, Copy)]
enum LadderMode {
    /// Union every resolving candidate, deduplicated by `(record_offset, delta)`
    /// and capped by `max_entries`.
    Union { max_entries: usize },
    /// Return the first resolving candidate from EOF; an over-cap candidate is
    /// skipped unless `refuse_over_cap` asks the call to fail instead.
    First { refuse_over_cap: bool },
}

/// The shared in-memory EOCD candidate ladder behind [`zip_parts_with_index`]
/// and [`first_eocd_zip_parts_with_policy`]: scan end-of-directory signatures
/// backward, resolve each candidate through [`resolve_eocd`], apply the lane's
/// entry cap and physical-fit checks, skip candidates the bounded [`DirMemo`]
/// already decides, and walk the central-directory records under
/// [`max_audited_cd_records`].
///
/// Every refusal is returned as a [`ZipAuditError`]; the first-resolving lane
/// maps any refusal to an absent directory in its thin wrapper.
fn walk_eocd_candidates<'a>(
    mut index: EocdScanIndex<'a>,
    mode: LadderMode,
) -> Result<Option<Vec<ZipPart<'a>>>, ZipAuditError> {
    let bytes = index.bytes;
    let union_mode = matches!(mode, LadderMode::Union { .. });
    let max_total_records = max_audited_cd_records(bytes.len());
    let mut walked_records: u64 = 0;
    let mut memo = DirMemo::default();
    let mut saw_signature = false;
    let mut resolved_any = false;
    let mut union: Vec<ZipPart<'a>> = Vec::new();
    let mut seen_parts: HashSet<(usize, u64)> = HashSet::new();
    let mut scratch_parts: Vec<ZipPart<'a>> = Vec::new();
    // Only the union lane records each part's central-directory offset for its
    // `(record_offset, delta)` deduplication key.
    let mut scratch_offsets: Vec<usize> = Vec::new();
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
                return Err(ZipAuditError::unparsed(
                    "end-of-directory candidates exceed this lane's signature-index budget",
                ));
            }
            Err(EocdIndexError::OutOfMemory) => {
                return Err(ZipAuditError::unparsed(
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
            match mode {
                LadderMode::First { .. } => return Ok(Some(Vec::new())),
                // An empty directory contributes nothing; the reader's own
                // missing-part error stands for the candidate it picks.
                LadderMode::Union { .. } => {
                    resolved_any = true;
                    continue;
                }
            }
        }
        let base = match mode {
            LadderMode::Union { max_entries } => {
                let Some(base) = usize::try_from(base).ok() else {
                    continue;
                };
                // A record needs at least its 46 fixed bytes: an entry count
                // the span between the directory's first record and the end
                // of file cannot physically hold is forged, and walking it is
                // waste (the reader's own sequential walk would die the same
                // way, rejecting the candidate).
                if records.saturating_mul(46) > bytes.len().saturating_sub(base) as u64 {
                    continue;
                }
                // The per-candidate entry cap: refused before the walk
                // materializes anything, so a directory claiming millions of
                // records costs one comparison rather than one allocation per
                // record.
                if records > max_entries as u64 {
                    return Err(ZipAuditError::TooManyEntries {
                        entries: records,
                        ceiling: max_entries,
                    });
                }
                base
            }
            LadderMode::First { refuse_over_cap } => {
                // The sniffing cap is checked before the physical-fit test so
                // an over-cap directory cannot hide behind a fit rejection.
                if records > SNIFF_MAX_ZIP_ENTRIES {
                    if refuse_over_cap {
                        return Ok(None);
                    }
                    // Skip an over-cap candidate and keep scanning earlier EOCD
                    // signatures, matching the seekable walker's FirstResolving
                    // policy so a forged trailing ZIP64 decoy cannot hide a real
                    // directory.
                    continue;
                }
                let Some(base) = usize::try_from(base).ok() else {
                    continue;
                };
                if records.saturating_mul(46) > bytes.len().saturating_sub(base) as u64 {
                    continue;
                }
                base
            }
        };
        let Ok(record_slots) = usize::try_from(records) else {
            continue;
        };
        if memo.skips(base as u64, delta, records) {
            continue;
        }
        scratch_parts.clear();
        // The entry caps above bound these reservations. Make allocation
        // failure a refusal rather than an abort while the untrusted walk
        // materializes its records.
        scratch_parts.try_reserve(record_slots).map_err(|_| {
            ZipAuditError::unparsed(
                "insufficient memory to retain this lane's central-directory entries",
            )
        })?;
        if union_mode {
            scratch_offsets.clear();
            scratch_offsets.try_reserve(record_slots).map_err(|_| {
                ZipAuditError::unparsed(
                    "insufficient memory to retain this lane's central-directory entries",
                )
            })?;
        }
        match walk_cd_records(
            bytes,
            base,
            records,
            delta,
            max_total_records,
            &mut walked_records,
            |record_offset, part| {
                if union_mode {
                    scratch_offsets.push(record_offset);
                }
                scratch_parts.push(part);
            },
        ) {
            CdWalkOutcome::BudgetExhausted => {
                return Err(ZipAuditError::unparsed(
                    "end-of-directory candidates exceed this lane's central-directory audit budget",
                ));
            }
            CdWalkOutcome::FailedAt(at_idx) => {
                memo.record_failure(base as u64, delta, at_idx)
                    .map_err(|err| ZipAuditError::unparsed(err.reason()))?;
                continue;
            }
            CdWalkOutcome::Complete => {}
        }
        match mode {
            LadderMode::First { .. } => return Ok(Some(scratch_parts)),
            LadderMode::Union { max_entries } => {
                // Only a candidate whose records fully parse counts as
                // resolved: one whose walk dies mid-record is a candidate the
                // reader's own walk rejects the same way, so neither side ever
                // reads a partial take.
                memo.record_complete(base as u64, delta, records)
                    .map_err(|err| ZipAuditError::unparsed(err.reason()))?;
                resolved_any = true;
                for (&record_offset, part) in scratch_offsets.iter().zip(scratch_parts.drain(..)) {
                    let key = (record_offset, delta);
                    if seen_parts.contains(&key) {
                        continue;
                    }
                    // Refuse the first new entry past the cap, before retaining
                    // it. Both collections reserve fallibly so an allocation
                    // failure is an unauditable-container error rather than a
                    // process abort.
                    if union.len() >= max_entries {
                        return Err(ZipAuditError::TooManyEntries {
                            entries: (union.len() as u64).saturating_add(1),
                            ceiling: max_entries,
                        });
                    }
                    union.try_reserve(1).map_err(|_| {
                        ZipAuditError::unparsed(
                            "insufficient memory to retain this lane's central-directory entries",
                        )
                    })?;
                    seen_parts.try_reserve(1).map_err(|_| {
                        ZipAuditError::unparsed(
                            "insufficient memory to retain this lane's central-directory entries",
                        )
                    })?;
                    seen_parts.insert(key);
                    union.push(part);
                }
            }
        }
    }
    match mode {
        LadderMode::Union { .. } => {
            if !saw_signature {
                return Ok(None);
            }
            if resolved_any {
                Ok(Some(union))
            } else {
                Err(ZipAuditError::unparsed(
                    "no end-of-directory candidate resolved to a central directory",
                ))
            }
        }
        LadderMode::First { .. } => Ok(None),
    }
}

/// The bounded tail window a seekable reader materializes first: room for the
/// end-of-directory record (22 bytes plus its 64 KiB comment bound) and a
/// central directory naming roughly twenty thousand entries at 46 fixed bytes
/// each. The fast path for any container whose directory fits here reads
/// exactly this much.
pub(crate) const SEEK_TAIL_WINDOW_BYTES: usize = 1024 * 1024;

/// The most a seekable reader searches before a zip64 locator when locating a
/// zip64 end-of-directory record outside the tail window.
pub(crate) const SEEK_ZIP64_RECORD_CAP: usize = 1024 * 1024;

/// The most a seekable reader materializes as its central-directory region
/// buffer when the directory does not fit the tail window: 16 MiB of
/// directory records plus the 1 MiB tail the zip64 record, locator, and end
/// record live in (17 MiB total). Request-local signature-index and
/// directory-memo tables are bounded separately.
pub(crate) const SEEK_DIRECTORY_REGION_CAP: usize = 17 * 1024 * 1024;

/// Why a seekable container's directory could not be walked. Callers that owe
/// a fail-closed answer map `OverCap` and `Unresolved` to typed refusals; the
/// document sniffer maps both to `None`. Reader failures (including short reads
/// when a file shrinks after being opened) stay `Io` on both surfaces.
#[derive(Debug)]
pub(crate) enum ZipSeekError {
    Io(std::io::Error),
    /// A candidate or the scan itself exceeded a bounded seek, entry, or
    /// directory-audit cap.
    OverCap(&'static str),
    /// An end-of-directory signature appeared, but no candidate resolved to a
    /// valid central directory within the bounded windows.
    Unresolved(&'static str),
}

/// Read exactly `span` bytes starting at `offset` (caller-anchored within the
/// opened length). A short read means the underlying input shrank under the
/// read and surfaces as an environmental `UnexpectedEof` I/O error rather than
/// an unresolvable ZIP.
fn read_exact_at<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    offset: u64,
    span: usize,
) -> Result<Vec<u8>, ZipSeekError> {
    use std::io::{Error, ErrorKind, Read as _, SeekFrom};
    reader
        .seek(SeekFrom::Start(offset))
        .map_err(ZipSeekError::Io)?;
    let (buf, _) = read_bounded_into(reader.by_ref().take(span as u64), Vec::new(), span)
        .map_err(ZipSeekError::Io)?;
    if buf.len() != span {
        return Err(ZipSeekError::Io(Error::new(
            ErrorKind::UnexpectedEof,
            "the container is shorter than the length it was opened with",
        )));
    }
    Ok(buf)
}

/// Outcome of evaluating one EOCD candidate inside the currently materialized
/// tail/region buffer of [`walk_seekable_zip_parts`].
enum SeekableStep<'a> {
    /// All central-directory records for this candidate parsed cleanly.
    Resolved(Vec<ZipPart<'a>>),
    /// The ZIP reader's own acceptance rules reject this candidate; continue
    /// scanning earlier EOCD signatures.
    Rejected,
    /// The candidate is valid so far, but its central directory or zip64
    /// record starts before the currently materialized buffer (still within
    /// [`SEEK_DIRECTORY_REGION_CAP`]). Expand the buffer to cover this offset
    /// and re-evaluate this exact candidate before considering earlier ones.
    NeedRegion(u64),
    /// This candidate cannot be resolved within the seek or entry caps;
    /// earlier candidates may still be tried.
    OverCap(&'static str),
    /// The scan's cumulative signature-index or record-walk budget is
    /// exhausted, so scanning stops immediately (matching
    /// [`first_eocd_zip_parts_with_index`]).
    BudgetExhausted(&'static str),
}

/// How [`walk_seekable_zip_parts`] handles a resolving candidate that follows
/// an earlier-in-backward-order over-cap candidate.
enum SeekableDispatch<F> {
    /// Format sniffing: accept the first (closest to EOF) resolving candidate.
    FirstResolving(F),
    /// Fail-closed security inspection: if a closer-to-EOF candidate hit a
    /// cap, only positive evidence (`Ok(true)`) or an environmental I/O error
    /// may conclude the call; a negative answer still fails closed.
    FailClosed(F),
    /// Selected-part reads: refuse an over-cap candidate immediately without
    /// inspecting an earlier directory or reading any of its parts.
    SelectedReads(F),
}

/// Read a seekable container's central directory within bounded windows and
/// hand its records to `inspect` while the buffer they borrow from is alive.
///
/// Candidates are evaluated strictly in backward order from EOF through the
/// same acceptance ladder as [`resolve_eocd`]. The common shape reads one
/// [`SEEK_TAIL_WINDOW_BYTES`] tail window. When a valid candidate's declared
/// directory or zip64 record starts before the current buffer (and within
/// [`SEEK_DIRECTORY_REGION_CAP`]), the missing prefix is read once and
/// prepended so that candidate is resolved before any earlier EOCD in the
/// tail can hijack the result. At most two expansions run per call, bounding
/// the materialized directory-region buffer and its I/O to
/// [`SEEK_DIRECTORY_REGION_CAP`]. Beyond that buffer, one call also retains a
/// bounded request-local signature index ([`EocdScanIndex`]), a [`DirMemo`]
/// capped at [`MAX_DIRECTORY_MEMO_ENTRIES`] entries, and at most
/// [`SNIFF_MAX_ZIP_ENTRIES`] returned records.
///
/// `Ok(None)` means the windows carry no end-of-directory signature at all.
/// `Err(ZipSeekError::Unresolved)` means a ZIP signature was present but no
/// candidate resolved within the bounds.
pub(crate) fn with_seekable_zip_parts<R, T>(
    reader: &mut R,
    len: u64,
    inspect: impl FnOnce(&mut R, &[ZipPart<'_>]) -> T,
) -> Result<Option<T>, ZipSeekError>
where
    R: std::io::Read + std::io::Seek,
{
    let mut inspect = Some(inspect);
    walk_seekable_zip_parts(
        reader,
        len,
        SeekableDispatch::FirstResolving(|r: &mut R, parts: &[ZipPart<'_>]| {
            inspect.take().expect("FirstResolving runs once")(r, parts)
        }),
        |_| false,
    )
}

/// Seekable selected-read counterpart to
/// [`first_eocd_zip_parts_fail_closed`]: an over-cap candidate closer to EOF
/// stays a refusal even when an earlier directory resolves.
pub(crate) fn with_seekable_zip_parts_fail_closed<R, T>(
    reader: &mut R,
    len: u64,
    inspect: impl FnMut(&mut R, &[ZipPart<'_>]) -> T,
) -> Result<Option<T>, ZipSeekError>
where
    R: std::io::Read + std::io::Seek,
{
    walk_seekable_zip_parts(
        reader,
        len,
        SeekableDispatch::SelectedReads(inspect),
        |_| false,
    )
}

/// Fail-closed sibling of [`with_seekable_zip_parts`] for security callers
/// (`has_macros`). If a closer-to-EOF EOCD candidate exceeded the seek or entry
/// cap, an earlier resolving candidate is still checked for positive short-
/// circuit evidence (`Ok(true)`), while a negative answer fails closed with
/// the cap refusal rather than returning `Ok(false)`.
pub(crate) fn inspect_seekable_zip_fail_closed<R, E>(
    reader: &mut R,
    len: u64,
    inspect: impl FnMut(&mut R, &[ZipPart<'_>]) -> Result<bool, E>,
    is_environmental_io: impl Fn(&E) -> bool,
) -> Result<Option<Result<bool, E>>, ZipSeekError>
where
    R: std::io::Read + std::io::Seek,
{
    walk_seekable_zip_parts(
        reader,
        len,
        SeekableDispatch::FailClosed(inspect),
        |outcome| match outcome {
            Ok(true) => true,
            Ok(false) => false,
            Err(err) => is_environmental_io(err),
        },
    )
}

fn walk_seekable_zip_parts<R, T, F>(
    reader: &mut R,
    len: u64,
    mut dispatch: SeekableDispatch<F>,
    is_positive_or_io: impl Fn(&T) -> bool,
) -> Result<Option<T>, ZipSeekError>
where
    R: std::io::Read + std::io::Seek,
    F: FnMut(&mut R, &[ZipPart<'_>]) -> T,
{
    let min_allowed_start = len.saturating_sub(SEEK_DIRECTORY_REGION_CAP as u64);
    // The cast is lossless: `min` bounds the length by the window constant.
    let tail_len = len.min(SEEK_TAIL_WINDOW_BYTES as u64) as usize;
    let mut win_base = len - tail_len as u64;
    let mut buf = read_exact_at(reader, win_base, tail_len)?;
    let mut expansions: u8 = 0;

    let max_region_len = len.min(SEEK_DIRECTORY_REGION_CAP as u64) as usize;
    let max_total_records = max_audited_cd_records(max_region_len);
    let mut walked_records: u64 = 0;
    let mut seen_dirs = DirMemo::default();
    let mut probe_abs = len;
    let mut saw_signature = false;
    let mut over_cap_reason: Option<&'static str> = None;

    loop {
        let mut need_region: Option<u64> = None;
        {
            let mut index = EocdScanIndex::new(&buf, win_base);
            while probe_abs > win_base {
                let probe = (probe_abs - win_base) as usize;
                let Some(hit) = memchr::memrchr(0x06, &buf[..probe]) else {
                    break;
                };
                let Some(pos) = hit.checked_sub(3) else {
                    break;
                };
                if !buf[pos..=hit].starts_with(&ZIP_EOCD_SIG) {
                    probe_abs = win_base + hit as u64;
                    continue;
                }
                saw_signature = true;
                let step = evaluate_seekable_candidate(
                    &mut index,
                    pos,
                    len,
                    min_allowed_start,
                    max_total_records,
                    &mut walked_records,
                    &mut seen_dirs,
                );
                match step {
                    SeekableStep::NeedRegion(target) => {
                        // Anchor `probe_abs` right after this signature's last
                        // byte so the next outer pass re-evaluates this exact
                        // candidate first after expanding the buffer.
                        probe_abs = win_base + hit as u64 + 1;
                        need_region = Some(target);
                        break;
                    }
                    SeekableStep::Rejected => {
                        probe_abs = win_base + hit as u64;
                    }
                    SeekableStep::OverCap(reason) => {
                        if matches!(&dispatch, SeekableDispatch::SelectedReads(_)) {
                            return Err(ZipSeekError::OverCap(reason));
                        }
                        over_cap_reason.get_or_insert(reason);
                        probe_abs = win_base + hit as u64;
                    }
                    SeekableStep::BudgetExhausted(reason) => {
                        return Err(ZipSeekError::OverCap(reason));
                    }
                    SeekableStep::Resolved(parts) => match &mut dispatch {
                        SeekableDispatch::FirstResolving(inspect)
                        | SeekableDispatch::SelectedReads(inspect) => {
                            return Ok(Some(inspect(reader, &parts)));
                        }
                        SeekableDispatch::FailClosed(inspect) => {
                            let outcome = inspect(reader, &parts);
                            if over_cap_reason.is_none() || is_positive_or_io(&outcome) {
                                return Ok(Some(outcome));
                            }
                            return Err(ZipSeekError::OverCap(
                                over_cap_reason.expect("checked above"),
                            ));
                        }
                    },
                }
            }
        }
        let Some(target) = need_region else {
            break;
        };
        // First expansion reads only down to the candidate's declared start; a
        // second expansion (only reachable on hostile multi-EOCD inputs) jumps
        // straight to `min_allowed_start` so total I/O stays <= 17 MiB and at
        // most two buffer copies ever run.
        let next_base = if expansions == 0 {
            target
        } else {
            min_allowed_start
        };
        let missing = (win_base - next_base) as usize;
        let mut prefix = read_exact_at(reader, next_base, missing)?;
        prefix.extend_from_slice(&buf);
        buf = prefix;
        win_base = next_base;
        expansions += 1;
    }

    if !saw_signature {
        return Ok(None);
    }
    if let Some(reason) = over_cap_reason {
        return Err(ZipSeekError::OverCap(reason));
    }
    Err(ZipSeekError::Unresolved(
        "the container's zip central directory did not resolve within its bounded region",
    ))
}

/// Evaluate one EOCD candidate at `pos` inside `index.bytes` (sitting at
/// `index.base` in a `len`-byte input) under the exact [`resolve_eocd`] rules.
fn evaluate_seekable_candidate<'a>(
    index: &mut EocdScanIndex<'a>,
    pos: usize,
    len: u64,
    min_allowed_start: u64,
    max_total_records: u64,
    walked_records: &mut u64,
    seen_dirs: &mut DirMemo,
) -> SeekableStep<'a> {
    let win_base = index.base;
    let abs_pos = win_base + pos as u64;
    let Some(raw) = parse_eocd_raw(index.bytes, pos) else {
        return SeekableStep::Rejected;
    };
    let (records, cd_buf_pos, delta) = match raw {
        RawEocd::Zip32 {
            on_this_disk,
            total,
            cd_offset,
        } => {
            if total == 0 {
                if on_this_disk == 0 {
                    return SeekableStep::Resolved(Vec::new());
                }
                if cd_offset <= abs_pos {
                    return SeekableStep::Rejected;
                }
                if on_this_disk > SNIFF_MAX_ZIP_ENTRIES {
                    return SeekableStep::OverCap(
                        "the container's zip central directory exceeds the 100,000-entry seek cap",
                    );
                }
                if on_this_disk.saturating_mul(46) > len.saturating_sub(cd_offset) {
                    return SeekableStep::Rejected;
                }
                let Some(cd_buf_pos) = cd_offset
                    .checked_sub(win_base)
                    .and_then(|v| usize::try_from(v).ok())
                else {
                    return SeekableStep::Rejected;
                };
                (on_this_disk, cd_buf_pos, 0)
            } else {
                if cd_offset >= abs_pos {
                    return SeekableStep::Rejected;
                }
                let records = on_this_disk.max(total);
                if records > SNIFF_MAX_ZIP_ENTRIES {
                    return SeekableStep::OverCap(
                        "the container's zip central directory exceeds the 100,000-entry seek cap",
                    );
                }
                if records.saturating_mul(46) > len.saturating_sub(cd_offset) {
                    return SeekableStep::Rejected;
                }
                if cd_offset < win_base {
                    if cd_offset < min_allowed_start {
                        return SeekableStep::OverCap(
                            "the container's zip central directory lies past the 17 MiB seek cap",
                        );
                    }
                    return SeekableStep::NeedRegion(cd_offset);
                }
                let stated = (cd_offset - win_base) as usize;
                let base = match index.locate_cd_base(stated, pos) {
                    Ok(Some(base)) => base,
                    Ok(None) => return SeekableStep::Rejected,
                    Err(_) => {
                        return SeekableStep::BudgetExhausted(
                            "end-of-directory candidates exceed this lane's signature-index budget",
                        );
                    }
                };
                let delta = base as u64 - stated as u64;
                (records, base, delta)
            }
        }
        RawEocd::Zip64 {
            locator,
            locator_disk,
            declared_record,
        } => {
            let abs_locator = win_base + locator as u64;
            if declared_record >= abs_locator {
                return SeekableStep::Rejected;
            }
            let search_start =
                declared_record.max(abs_locator.saturating_sub(SEEK_ZIP64_RECORD_CAP as u64));
            if search_start < win_base {
                if search_start < min_allowed_start {
                    return SeekableStep::OverCap(
                        "the container's zip central directory lies past the 17 MiB seek cap",
                    );
                }
                return SeekableStep::NeedRegion(search_start);
            }
            let search_pos = (search_start - win_base) as usize;
            let record = match index.first_zip64_record(locator, search_pos, locator_disk) {
                Ok(Some(record)) => record,
                Ok(None) => {
                    if declared_record < search_start {
                        return SeekableStep::OverCap(
                            "the container's zip64 end-of-directory record lies past the 1 MiB seek cap",
                        );
                    }
                    return SeekableStep::Rejected;
                }
                Err(_) => {
                    return SeekableStep::BudgetExhausted(
                        "end-of-directory candidates exceed this lane's signature-index budget",
                    );
                }
            };
            let bytes = index.bytes;
            let (Some(disk), Some(disk_with), Some(on_this_disk), Some(count), Some(cd_offset)) = (
                le32(bytes, record + 16),
                le32(bytes, record + 20),
                le64(bytes, record + 24),
                le64(bytes, record + 32),
                le64(bytes, record + 48),
            ) else {
                return SeekableStep::Rejected;
            };
            if disk != disk_with || on_this_disk > count {
                return SeekableStep::Rejected;
            }
            if count == 0 {
                return SeekableStep::Resolved(Vec::new());
            }
            if count > SNIFF_MAX_ZIP_ENTRIES {
                return SeekableStep::OverCap(
                    "the container's zip central directory exceeds the 100,000-entry seek cap",
                );
            }
            let abs_record = win_base + record as u64;
            let delta = abs_record - declared_record;
            let Some(actual_cd_start) = cd_offset.checked_add(delta) else {
                return SeekableStep::Rejected;
            };
            if count.saturating_mul(46) > len.saturating_sub(actual_cd_start) {
                return SeekableStep::Rejected;
            }
            if actual_cd_start < win_base {
                if actual_cd_start < min_allowed_start {
                    return SeekableStep::OverCap(
                        "the container's zip central directory lies past the 17 MiB seek cap",
                    );
                }
                return SeekableStep::NeedRegion(actual_cd_start);
            }
            let cd_buf_pos = (actual_cd_start - win_base) as usize;
            (count, cd_buf_pos, delta)
        }
    };

    let bytes = index.bytes;
    if records.saturating_mul(46) > bytes.len().saturating_sub(cd_buf_pos) as u64 {
        return SeekableStep::Rejected;
    }
    let abs_cd_base = win_base + cd_buf_pos as u64;
    if seen_dirs.skips(abs_cd_base, delta, records) {
        return SeekableStep::Rejected;
    }
    let Ok(record_slots) = usize::try_from(records) else {
        return SeekableStep::Rejected;
    };
    let mut parts = Vec::new();
    if parts.try_reserve(record_slots).is_err() {
        return SeekableStep::BudgetExhausted(
            "insufficient memory to retain this lane's central-directory entries",
        );
    }
    match walk_cd_records(
        bytes,
        cd_buf_pos,
        records,
        delta,
        max_total_records,
        walked_records,
        |_, part| parts.push(part),
    ) {
        CdWalkOutcome::BudgetExhausted => SeekableStep::BudgetExhausted(
            "end-of-directory candidates exceed this lane's central-directory audit budget",
        ),
        CdWalkOutcome::FailedAt(at_idx) => {
            match seen_dirs.record_failure(abs_cd_base, delta, at_idx) {
                Ok(()) => SeekableStep::Rejected,
                Err(err) => SeekableStep::BudgetExhausted(err.reason()),
            }
        }
        CdWalkOutcome::Complete => SeekableStep::Resolved(parts),
    }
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
///
/// Both tables are bounded alongside the separate per-candidate
/// directory-state memo capped by [`MAX_DIRECTORY_MEMO_ENTRIES`].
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
            let Some(RawEocd::Zip64 {
                locator,
                locator_disk,
                declared_record,
            }) = parse_eocd_raw(bytes, eocd_pos)
            else {
                continue;
            };
            debug_assert_eq!(locator, expected_locator);
            let abs_locator = base.saturating_add(locator as u64);
            if declared_record >= abs_locator {
                continue;
            }
            let search_start = if base == 0 {
                declared_record
            } else {
                declared_record.max(abs_locator.saturating_sub(SEEK_ZIP64_RECORD_CAP as u64))
            };
            let Some(declared_start) = search_start
                .checked_sub(base)
                .and_then(|v| usize::try_from(v).ok())
            else {
                continue;
            };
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

/// Window-independent outcome of [`parse_eocd_raw`]: fixed EOCD fields and
/// locator checks without translating input-absolute offsets into a window.
enum RawEocd {
    Zip32 {
        on_this_disk: u64,
        total: u64,
        cd_offset: u64,
    },
    Zip64 {
        locator: usize,
        locator_disk: u32,
        declared_record: u64,
    },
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

/// Parse the fixed EOCD candidate at `eocd_pos` and apply the window-
/// independent acceptance checks shared by [`parse_eocd_candidate`],
/// [`evaluate_seekable_candidate`], and [`EocdScanIndex::build_zip64_first_match`].
fn parse_eocd_raw(bytes: &[u8], eocd_pos: usize) -> Option<RawEocd> {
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
        return Some(RawEocd::Zip64 {
            locator,
            locator_disk,
            declared_record,
        });
    }
    Some(RawEocd::Zip32 {
        on_this_disk,
        total,
        cd_offset,
    })
}

/// Parse the fixed EOCD candidate at `eocd_pos` and apply the shared
/// candidate- and locator-level acceptance checks in window coordinates
/// (`base`).
fn parse_eocd_candidate(bytes: &[u8], base: u64, eocd_pos: usize) -> Option<ParsedEocd> {
    match parse_eocd_raw(bytes, eocd_pos)? {
        RawEocd::Zip32 {
            on_this_disk,
            total,
            cd_offset,
        } => Some(ParsedEocd::Zip32 {
            on_this_disk,
            total,
            cd_offset,
        }),
        RawEocd::Zip64 {
            locator,
            locator_disk,
            declared_record,
        } => {
            let declared_start = usize::try_from(declared_record.checked_sub(base)?).ok()?;
            if declared_start >= locator {
                return None;
            }
            Some(ParsedEocd::Zip64 {
                locator,
                locator_disk,
                declared_start,
            })
        }
    }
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
/// reader counts records from the on-this-disk field alone (zip 9.9's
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
    let crc32 = le32(bytes, at + 16)?;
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
            strong_encryption: flags & 0x40 != 0,
            compressed_size,
            uncompressed_size,
            crc32,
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

/// Locate a ZIP part's compressed byte span through its local file header,
/// after [`local_header`] has verified the header is this entry's own.
fn part_compressed_span<'a>(
    bytes: &'a [u8],
    part: &ZipPart<'_>,
) -> Result<&'a [u8], ZipAuditError> {
    let header = local_header(bytes, part)?;
    compressed_span(bytes, header.data_start, part)
}

/// The bytes one part inflates to, counted (never materialized: the only
/// buffer is the caller's hoisted `scratch`) under a hard stop at
/// `remaining + 1`. `remaining` is what the parts audited before this one left
/// of the total ceiling: stopping one byte past it is enough for the caller to
/// refuse, so a container of many parts inflates at most `ceiling + 1` bytes in
/// total instead of `ceiling + 1` per part. The span is the reader's own: data
/// located through the LOCAL header (its name/extra lengths are the ones that
/// matter and can differ from the central record's), sized by the central
/// directory's compressed size, which is what the reader's `find_content`
/// takes its compressed stream to.
///
/// The per-part ceiling and the inflate ratio are checked against what the
/// part actually produces and consumes, never against a declared size. The
/// ratio's compressed side is the decoder's own `total_in()`, measured after
/// every read, so the stop lands as soon as the bytes justify refusing rather
/// than at the next absolute ceiling.
pub(crate) fn part_inflated_bytes(
    bytes: &[u8],
    part: &ZipPart<'_>,
    remaining: u64,
    limits: &ZipAuditLimits,
    scratch: &mut [u8],
) -> Result<u64, ZipAuditError> {
    let span = part_compressed_span(bytes, part)?;
    match part.method {
        // Stored: the inflated bytes are the span.
        0 => {
            let produced = span.len() as u64;
            if produced > limits.max_part_bytes {
                return Err(ZipAuditError::InflatedPart {
                    part: part.name.to_vec(),
                    part_inflated: produced,
                    ceiling: limits.max_part_bytes,
                });
            }
            Ok(produced)
        }
        // Deflated: count the inflate under the remaining budget.
        8 => {
            use std::io::Read as _;
            // `bufread` decodes the slice directly; the `read` flavour would
            // wrap it in a 32 KiB `BufReader` allocated per part.
            let mut decoder = flate2::bufread::DeflateDecoder::new(span);
            let mut count: u64 = 0;
            let hard_stop = limits.max_part_bytes.min(remaining).saturating_add(1);
            loop {
                if count >= hard_stop {
                    break;
                }
                let want = usize::try_from(hard_stop - count)
                    .unwrap_or(usize::MAX)
                    .min(scratch.len());
                match decoder.read(&mut scratch[..want]) {
                    Ok(0) => break,
                    Ok(n) => {
                        count += n as u64;
                        if count > limits.max_part_bytes {
                            return Err(ZipAuditError::InflatedPart {
                                part: part.name.to_vec(),
                                part_inflated: count,
                                ceiling: limits.max_part_bytes,
                            });
                        }
                        if ratio_exceeded(count, decoder.total_in(), limits) {
                            return Err(ZipAuditError::InflatedRatio {
                                part: part.name.to_vec(),
                                inflated: count,
                                consumed: decoder.total_in(),
                            });
                        }
                    }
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
    /// The seekable reader itself failed, rather than the part proving
    /// unreadable as ZIP bytes.
    Io(std::io::Error),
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
        8 => inflate_bounded(span, cap),
        _ => BoundedPart::Unreadable,
    }
}

/// [`read_zip_part_bounded`]'s seekable twin: read one stored or deflated part
/// through its LOCAL header (whose name/extra lengths can differ from the
/// central record's, exactly as [`part_compressed_span`] reads them) by seeking
/// the reader the directory came from, into memory up to `cap` bytes and never
/// trusting a declared size. The same name, method, and encryption checks as
/// the in-memory reader keep both sniffing lanes on one contract.
///
/// `len` is the container's opened length so genuinely truncated archive spans
/// (extending past `len`) stay `Unreadable`, while a short read inside
/// `0..len` (the file shrank after open) stays `Io(UnexpectedEof)`.
pub(crate) fn read_zip_part_from_seekable<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    len: u64,
    part: &ZipPart<'_>,
    cap: usize,
) -> BoundedPart {
    use std::io::{Error, ErrorKind, Read as _, SeekFrom};
    if part.strong_encryption || part.encrypted {
        return BoundedPart::Unreadable;
    }
    if part
        .header_start
        .checked_add(30)
        .is_none_or(|end| end > len)
    {
        return BoundedPart::Unreadable;
    }
    if let Err(err) = reader.seek(SeekFrom::Start(part.header_start)) {
        return BoundedPart::Io(err);
    }
    let mut fixed = [0u8; 30];
    if let Err(err) = reader.read_exact(&mut fixed) {
        // The 30-byte header lay inside `0..len` at open time, so even
        // `UnexpectedEof` here means the file shrank under the read.
        return BoundedPart::Io(err);
    }
    let Some(offset) = local_header_data_offset(&fixed) else {
        return BoundedPart::Unreadable;
    };
    let name_len = le16(&fixed, 26).expect("fixed local header is 30 bytes") as usize;
    let name_end = part
        .header_start
        .checked_add(30)
        .and_then(|start| start.checked_add(name_len as u64));
    if name_end.is_none_or(|end| end > len) {
        return BoundedPart::Unreadable;
    }
    let mut name = vec![0u8; name_len];
    if let Err(err) = reader.read_exact(&mut name) {
        return BoundedPart::Io(err);
    }
    if local_header_matches_part(&fixed, &name, part).is_err() {
        return BoundedPart::Unreadable;
    }
    let Some(data_start) = part.header_start.checked_add(offset as u64) else {
        return BoundedPart::Unreadable;
    };
    if data_start > len {
        return BoundedPart::Unreadable;
    }
    match part.method {
        0 => {
            // Stored: the inflated bytes are the compressed span, read
            // through the +1 sentinel that tells an over-cap part apart
            // from one that merely fills the cap exactly. A declared span that
            // extends past `len` is genuinely truncated (`Unreadable`), while a
            // short read inside `0..len` means the file shrank (`Io`).
            let span = part.compressed_size.min((cap as u64).saturating_add(1));
            if data_start.checked_add(span).is_none_or(|end| end > len) {
                return BoundedPart::Unreadable;
            }
            if let Err(err) = reader.seek(SeekFrom::Start(data_start)) {
                return BoundedPart::Io(err);
            }
            let mut out = Vec::new();
            if let Err(err) = reader.by_ref().take(span).read_to_end(&mut out) {
                return BoundedPart::Io(err);
            }
            if (out.len() as u64) < span {
                return BoundedPart::Io(Error::new(
                    ErrorKind::UnexpectedEof,
                    "the container is shorter than the length it was opened with",
                ));
            }
            if out.len() > cap {
                BoundedPart::ExceedsCap
            } else {
                BoundedPart::Ok(out)
            }
        }
        8 => {
            if let Err(err) = reader.seek(SeekFrom::Start(data_start)) {
                return BoundedPart::Io(err);
            }
            // Only the bytes inside `data_start..len` existed at open time.
            // `ExpectedSpanReader` turns a premature EOF before that count into
            // an environmental `Io(UnexpectedEof)` while delivering a clean
            // `Ok(0)` at the end of the span so a genuinely truncated deflate
            // payload inside an intact file remains `Unreadable`.
            let expected = part.compressed_size.min(len - data_start);
            let span = ExpectedSpanReader {
                inner: reader.by_ref(),
                remaining: expected,
            };
            inflate_bounded(span, cap)
        }
        _ => BoundedPart::Unreadable,
    }
}

/// Bounded reader over a byte range verified to exist within the file's opened
/// length: returns `Ok(0)` once `remaining` bytes have been delivered, and
/// surfaces an environmental `UnexpectedEof` if the underlying reader hits EOF
/// earlier (meaning the file shrank after open).
struct ExpectedSpanReader<R> {
    inner: R,
    remaining: u64,
}

impl<R: std::io::Read> std::io::Read for ExpectedSpanReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.remaining == 0 || buf.is_empty() {
            return Ok(0);
        }
        let limit = usize::try_from(self.remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        loop {
            match self.inner.read(&mut buf[..limit]) {
                Ok(0) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::UnexpectedEof,
                        "the container is shorter than the length it was opened with",
                    ));
                }
                Ok(n) => {
                    self.remaining -= n as u64;
                    return Ok(n);
                }
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
    }
}

/// Inflate a deflated ZIP part into memory up to `cap` bytes, stopping at
/// `cap + 1` without trusting declared sizes. `compressed` is the part's
/// compressed stream: a sliced span in memory, a bounded file read otherwise.
fn inflate_bounded<R: std::io::Read>(compressed: R, cap: usize) -> BoundedPart {
    use std::cell::Cell;
    use std::io::Read as _;
    use std::rc::Rc;

    // flate2 uses overlapping error kinds for malformed deflate and for an
    // underlying reader. Record which side failed instead of guessing from
    // ErrorKind, so a reader's `Other` or `InvalidInput` stays an I/O error.
    struct TrackReader<R> {
        inner: R,
        failed: Rc<Cell<bool>>,
    }
    impl<R: std::io::Read> std::io::Read for TrackReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            match self.inner.read(buf) {
                Err(err) if err.kind() != std::io::ErrorKind::Interrupted => {
                    self.failed.set(true);
                    Err(err)
                }
                result => result,
            }
        }
    }

    let failed = Rc::new(Cell::new(false));
    let tracked = TrackReader {
        inner: compressed,
        failed: Rc::clone(&failed),
    };
    let decoder = flate2::read::DeflateDecoder::new(tracked);
    let mut capped = decoder.take((cap as u64).saturating_add(1));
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
            Err(e) if failed.get() => return BoundedPart::Io(e),
            Err(_) => return BoundedPart::Unreadable,
        }
    }
}

/// Outcome of a checked selected-part read.
#[derive(Debug)]
pub(crate) enum CheckedPartOutcome {
    /// The complete part bytes, at most the supplied cap, with its central
    /// CRC-32 verified and its inflate ratio admitted.
    Complete(Vec<u8>),
    /// The part produced more than the supplied cap. A stored part reports its
    /// exact verified span length so callers can apply the zero-work oversize
    /// shortcut without materializing the bytes.
    ExceedsCap { stored_span_len: Option<u64> },
}

/// A checked selected-part read with the actual number of produced bytes,
/// reported even on overflow and failure so callers can charge cumulative
/// budgets accurately.
#[derive(Debug)]
pub(crate) struct CheckedPartRead {
    pub(crate) outcome: CheckedPartOutcome,
    pub(crate) produced: u64,
}

/// A hard failure of a checked selected-part read: the container or part is
/// malformed, encrypted, over the inflate-ratio guard, or failed CRC-32. These
/// abort the whole call rather than degrading to a skipped part.
#[derive(Debug)]
pub(crate) struct CheckedPartError {
    pub(crate) reason: CheckedPartErrorReason,
    pub(crate) produced: u64,
}

#[derive(Debug)]
pub(crate) enum CheckedPartErrorReason {
    Zip(ZipAuditError),
    CrcMismatch {
        part: Vec<u8>,
        expected: u32,
        actual: u32,
    },
    MalformedDeflate {
        part: Vec<u8>,
        detail: String,
    },
    Io(std::io::Error),
}

impl std::fmt::Display for CheckedPartErrorReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Zip(err) => write!(f, "{err}"),
            Self::CrcMismatch {
                part,
                expected,
                actual,
            } => write!(
                f,
                "part '{}' failed CRC-32 verification (central 0x{expected:08x}, produced 0x{actual:08x})",
                String::from_utf8_lossy(part)
            ),
            Self::MalformedDeflate { part, detail } => write!(
                f,
                "part '{}' did not inflate: {detail}",
                String::from_utf8_lossy(part)
            ),
            Self::Io(err) => write!(f, "{err}"),
        }
    }
}

fn zip_part_error(err: ZipAuditError, produced: u64) -> CheckedPartError {
    CheckedPartError {
        reason: CheckedPartErrorReason::Zip(err),
        produced,
    }
}

/// Read one stored or deflated ZIP part into memory up to `cap` bytes,
/// enforcing the local/central directory match, the inflate-ratio guard above
/// its floor, and streaming central CRC-32 verification. Stops at `cap + 1`
/// produced bytes without trusting declared sizes, reporting the actual
/// produced byte count even when the read overflows or fails.
pub(crate) fn read_zip_part_bounded_checked(
    bytes: &[u8],
    part: &ZipPart<'_>,
    cap: usize,
) -> Result<CheckedPartRead, CheckedPartError> {
    let header = local_header(bytes, part).map_err(|err| zip_part_error(err, 0))?;
    let span =
        compressed_span(bytes, header.data_start, part).map_err(|err| zip_part_error(err, 0))?;
    read_checked_span(span, part, cap)
}

fn read_checked_span(
    span: &[u8],
    part: &ZipPart<'_>,
    cap: usize,
) -> Result<CheckedPartRead, CheckedPartError> {
    match part.method {
        0 => {
            let produced = span.len() as u64;
            if span.len() > cap {
                return Ok(CheckedPartRead {
                    outcome: CheckedPartOutcome::ExceedsCap {
                        stored_span_len: Some(produced),
                    },
                    produced: (cap as u64).saturating_add(1),
                });
            }
            let actual = crc32fast::hash(span);
            if actual != part.crc32 {
                return Err(CheckedPartError {
                    reason: CheckedPartErrorReason::CrcMismatch {
                        part: part.name.to_vec(),
                        expected: part.crc32,
                        actual,
                    },
                    produced,
                });
            }
            Ok(CheckedPartRead {
                outcome: CheckedPartOutcome::Complete(span.to_vec()),
                produced,
            })
        }
        8 => {
            use std::io::Read as _;
            let mut decoder = flate2::bufread::DeflateDecoder::new(span);
            let limit = (cap as u64).saturating_add(1);
            let mut produced: u64 = 0;
            let mut out = Vec::new();
            let mut hasher = crc32fast::Hasher::new();
            let mut scratch = [0u8; 16 * 1024];
            loop {
                let remaining = limit.saturating_sub(produced);
                let want = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(scratch.len());
                if want == 0 {
                    return Ok(CheckedPartRead {
                        outcome: CheckedPartOutcome::ExceedsCap {
                            stored_span_len: None,
                        },
                        produced,
                    });
                }
                match decoder.read(&mut scratch[..want]) {
                    Ok(0) => break,
                    Ok(n) => {
                        produced = produced.saturating_add(n as u64);
                        let consumed = decoder.total_in();
                        if ratio_exceeded(produced, consumed, &ZipAuditLimits::DEFAULT) {
                            return Err(CheckedPartError {
                                reason: CheckedPartErrorReason::Zip(ZipAuditError::InflatedRatio {
                                    part: part.name.to_vec(),
                                    inflated: produced,
                                    consumed,
                                }),
                                produced,
                            });
                        }
                        if produced > cap as u64 {
                            return Ok(CheckedPartRead {
                                outcome: CheckedPartOutcome::ExceedsCap {
                                    stored_span_len: None,
                                },
                                produced,
                            });
                        }
                        hasher.update(&scratch[..n]);
                        out.extend_from_slice(&scratch[..n]);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(CheckedPartError {
                            reason: CheckedPartErrorReason::MalformedDeflate {
                                part: part.name.to_vec(),
                                detail: err.to_string(),
                            },
                            produced,
                        });
                    }
                }
            }
            let actual = hasher.finalize();
            if actual != part.crc32 {
                return Err(CheckedPartError {
                    reason: CheckedPartErrorReason::CrcMismatch {
                        part: part.name.to_vec(),
                        expected: part.crc32,
                        actual,
                    },
                    produced,
                });
            }
            Ok(CheckedPartRead {
                outcome: CheckedPartOutcome::Complete(out),
                produced,
            })
        }
        _ => Err(zip_part_error(
            ZipAuditError::UnsupportedCompressionMethod {
                part: part.name.to_vec(),
                method: part.method,
            },
            0,
        )),
    }
}

/// [`read_zip_part_bounded_checked`]'s seekable twin: reads one stored or
/// deflated part through its local header into memory up to `cap` bytes with
/// the same name/method/encryption match, inflate-ratio guard, and streaming
/// central CRC-32 verification. `len` is the container's opened length so a
/// declared span past it is refused as truncated while an environmental short
/// read inside `0..len` stays an I/O error.
pub(crate) fn read_zip_part_from_seekable_checked<R: std::io::Read + std::io::Seek>(
    reader: &mut R,
    len: u64,
    part: &ZipPart<'_>,
    cap: usize,
) -> Result<CheckedPartRead, CheckedPartError> {
    use std::cell::Cell;
    use std::io::{Error, ErrorKind, Read as _, SeekFrom};
    use std::rc::Rc;

    if part.strong_encryption {
        return Err(zip_part_error(
            ZipAuditError::StrongEncryption {
                part: part.name.to_vec(),
            },
            0,
        ));
    }
    if part.encrypted {
        return Err(zip_part_error(
            ZipAuditError::EncryptedPart {
                part: part.name.to_vec(),
            },
            0,
        ));
    }
    if part
        .header_start
        .checked_add(30)
        .is_none_or(|end| end > len)
    {
        return Err(zip_part_error(
            ZipAuditError::UnreadableLocalHeader {
                part: part.name.to_vec(),
            },
            0,
        ));
    }
    reader
        .seek(SeekFrom::Start(part.header_start))
        .map_err(|err| CheckedPartError {
            reason: CheckedPartErrorReason::Io(err),
            produced: 0,
        })?;
    let mut fixed = [0u8; 30];
    reader
        .read_exact(&mut fixed)
        .map_err(|err| CheckedPartError {
            reason: CheckedPartErrorReason::Io(err),
            produced: 0,
        })?;
    let Some(offset) = local_header_data_offset(&fixed) else {
        return Err(zip_part_error(
            ZipAuditError::UnreadableLocalHeader {
                part: part.name.to_vec(),
            },
            0,
        ));
    };
    let name_len = le16(&fixed, 26).expect("fixed local header is 30 bytes") as usize;
    let name_end = part
        .header_start
        .checked_add(30)
        .and_then(|start| start.checked_add(name_len as u64));
    if name_end.is_none_or(|end| end > len) {
        return Err(zip_part_error(
            ZipAuditError::UnreadableLocalHeader {
                part: part.name.to_vec(),
            },
            0,
        ));
    }
    let mut name = vec![0u8; name_len];
    reader
        .read_exact(&mut name)
        .map_err(|err| CheckedPartError {
            reason: CheckedPartErrorReason::Io(err),
            produced: 0,
        })?;
    if let Err(err) = local_header_matches_part(&fixed, &name, part) {
        return Err(zip_part_error(err, 0));
    }
    let Some(data_start) = part.header_start.checked_add(offset as u64) else {
        return Err(zip_part_error(
            ZipAuditError::UnreadableLocalHeader {
                part: part.name.to_vec(),
            },
            0,
        ));
    };
    if data_start > len {
        return Err(zip_part_error(
            ZipAuditError::UnreadableLocalHeader {
                part: part.name.to_vec(),
            },
            0,
        ));
    }
    if !matches!(part.method, 0 | 8) {
        return Err(zip_part_error(
            ZipAuditError::UnsupportedCompressionMethod {
                part: part.name.to_vec(),
                method: part.method,
            },
            0,
        ));
    }
    if data_start
        .checked_add(part.compressed_size)
        .is_none_or(|end| end > len)
    {
        return Err(zip_part_error(
            ZipAuditError::TruncatedPart {
                part: part.name.to_vec(),
            },
            0,
        ));
    }
    match part.method {
        0 => {
            if part.compressed_size > cap as u64 {
                return Ok(CheckedPartRead {
                    outcome: CheckedPartOutcome::ExceedsCap {
                        stored_span_len: Some(part.compressed_size),
                    },
                    produced: (cap as u64).saturating_add(1),
                });
            }
            reader
                .seek(SeekFrom::Start(data_start))
                .map_err(|err| CheckedPartError {
                    reason: CheckedPartErrorReason::Io(err),
                    produced: 0,
                })?;
            let mut out = Vec::new();
            let mut hasher = crc32fast::Hasher::new();
            let mut scratch = [0u8; 16 * 1024];
            let mut remaining = part.compressed_size;
            let mut produced: u64 = 0;
            while remaining > 0 {
                let want = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(scratch.len());
                match reader.read(&mut scratch[..want]) {
                    Ok(0) => {
                        return Err(CheckedPartError {
                            reason: CheckedPartErrorReason::Io(Error::new(
                                ErrorKind::UnexpectedEof,
                                "the container is shorter than the length it was opened with",
                            )),
                            produced,
                        });
                    }
                    Ok(n) => {
                        remaining -= n as u64;
                        produced += n as u64;
                        hasher.update(&scratch[..n]);
                        out.extend_from_slice(&scratch[..n]);
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) => {
                        return Err(CheckedPartError {
                            reason: CheckedPartErrorReason::Io(err),
                            produced,
                        });
                    }
                }
            }
            let actual = hasher.finalize();
            if actual != part.crc32 {
                return Err(CheckedPartError {
                    reason: CheckedPartErrorReason::CrcMismatch {
                        part: part.name.to_vec(),
                        expected: part.crc32,
                        actual,
                    },
                    produced,
                });
            }
            Ok(CheckedPartRead {
                outcome: CheckedPartOutcome::Complete(out),
                produced,
            })
        }
        8 => {
            struct TrackReader<R> {
                inner: R,
                failed: Rc<Cell<bool>>,
            }
            impl<R: std::io::Read> std::io::Read for TrackReader<R> {
                fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                    match self.inner.read(buf) {
                        Err(err) if err.kind() != ErrorKind::Interrupted => {
                            self.failed.set(true);
                            Err(err)
                        }
                        result => result,
                    }
                }
            }

            reader
                .seek(SeekFrom::Start(data_start))
                .map_err(|err| CheckedPartError {
                    reason: CheckedPartErrorReason::Io(err),
                    produced: 0,
                })?;
            let failed = Rc::new(Cell::new(false));
            let span = ExpectedSpanReader {
                inner: reader.by_ref(),
                remaining: part.compressed_size,
            };
            let tracked = TrackReader {
                inner: span,
                failed: Rc::clone(&failed),
            };
            let mut decoder = flate2::read::DeflateDecoder::new(tracked);
            let limit = (cap as u64).saturating_add(1);
            let mut produced: u64 = 0;
            let mut out = Vec::new();
            let mut hasher = crc32fast::Hasher::new();
            let mut scratch = [0u8; 16 * 1024];
            loop {
                let remaining = limit.saturating_sub(produced);
                let want = usize::try_from(remaining)
                    .unwrap_or(usize::MAX)
                    .min(scratch.len());
                if want == 0 {
                    return Ok(CheckedPartRead {
                        outcome: CheckedPartOutcome::ExceedsCap {
                            stored_span_len: None,
                        },
                        produced,
                    });
                }
                match decoder.read(&mut scratch[..want]) {
                    Ok(0) => break,
                    Ok(n) => {
                        produced = produced.saturating_add(n as u64);
                        let consumed = decoder.total_in();
                        if ratio_exceeded(produced, consumed, &ZipAuditLimits::DEFAULT) {
                            return Err(CheckedPartError {
                                reason: CheckedPartErrorReason::Zip(ZipAuditError::InflatedRatio {
                                    part: part.name.to_vec(),
                                    inflated: produced,
                                    consumed,
                                }),
                                produced,
                            });
                        }
                        if produced > cap as u64 {
                            return Ok(CheckedPartRead {
                                outcome: CheckedPartOutcome::ExceedsCap {
                                    stored_span_len: None,
                                },
                                produced,
                            });
                        }
                        hasher.update(&scratch[..n]);
                        out.extend_from_slice(&scratch[..n]);
                    }
                    Err(err) if err.kind() == ErrorKind::Interrupted => continue,
                    Err(err) if failed.get() => {
                        return Err(CheckedPartError {
                            reason: CheckedPartErrorReason::Io(err),
                            produced,
                        });
                    }
                    Err(err) => {
                        return Err(CheckedPartError {
                            reason: CheckedPartErrorReason::MalformedDeflate {
                                part: part.name.to_vec(),
                                detail: err.to_string(),
                            },
                            produced,
                        });
                    }
                }
            }
            let actual = hasher.finalize();
            if actual != part.crc32 {
                return Err(CheckedPartError {
                    reason: CheckedPartErrorReason::CrcMismatch {
                        part: part.name.to_vec(),
                        expected: part.crc32,
                        actual,
                    },
                    produced,
                });
            }
            Ok(CheckedPartRead {
                outcome: CheckedPartOutcome::Complete(out),
                produced,
            })
        }
        _ => Err(zip_part_error(
            ZipAuditError::UnsupportedCompressionMethod {
                part: part.name.to_vec(),
                method: part.method,
            },
            0,
        )),
    }
}
