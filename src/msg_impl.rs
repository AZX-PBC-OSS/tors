//! The Outlook `.msg` engine (MS-OXMSG): an OLE2/[MS-CFB] compound-file
//! container holding a MAPI property table, a body (HTML, compressed RTF,
//! or plain text), and — for later surfaces — recipients and attachments.
//! Pure Rust, no pyo3: `documents_impl` routes `Kind::Msg` here and the
//! binding layer releases the GIL around the whole pass.
//!
//! # Why this module exists
//!
//! `.msg` shares the OLE magic with `.doc`/`.xls`/`.ppt`, but no office
//! stream: a converter that sniffs only the signature would either drop
//! the file or hand it to an office parser that fails deep inside. The
//! file is also a hostile-input surface of its own — a CFB directory can
//! alias streams over shared sectors, a declared stream size can claim
//! gigabytes, and a compressed-RTF header can claim a four-gigabyte
//! decompression — so the engine owns the bounds rather than trusting a
//! downstream parser.
//!
//! # Container access
//!
//! One guarded open helper (`open_guarded`) is the only way in. Before
//! `cfb` sees the file it walks the directory chain itself, enforcing the
//! [`MAX_DIRECTORY_ENTRIES`] cap using bounded DIFAT/FAT metadata reads:
//! `cfb 0.14`'s `open` materializes every directory entry, so a
//! post-open count could not stop the allocation. The directory chain is
//! walked (plus the bounded DIFAT chain when a large container places it
//! beyond the header's 109-entry window); the entries themselves are never
//! read by the guard. Stream
//! reads then go through `MessageReader`, which enforces a per-stream
//! ceiling and a cumulative read budget derived from the input size. No
//! `Vec::with_capacity(stream.len())` and no `read_to_end` on a declared
//! size: a stream that aliases other sectors or lies about its length
//! either fits the ceiling or fails closed. `cfb`'s own open validates the
//! FAT and MiniFAT (its duplicate-pointee pass rejects chains that point at
//! a sector twice, so a cycle cannot reach the crate's chain walker) and
//! walks the directory chain with a full visited set. The guard decides the
//! entry count from the FAT before that allocation and rejects an
//! under-declared DIFAT chain before cfb can amplify its repeated FAT reads.
//!
//! Attachments are metadata-only in V1: the engine never opens an
//! attachment sub-storage, so a `37010102` payload is never read (the
//! conversion tests prove the property with an unreadable payload chain).
//!
//! # Properties and bodies
//!
//! The root `__properties_version1.0` stream is a 32-byte header followed
//! by 16-byte entries ([MS-OXMSG] 2.4.1.1/2.4.2). Fixed-length values are
//! inline; variable-length values live in `__substg1.0_<tag>` streams.
//! Strings decode as UTF-16LE (`PtypString`) or through the message/
//! internet codepage (`PtypString8`), with Windows-1252 as the unknown-
//! codepage fallback. `PtypTime` is a FILETIME, converted with a checked
//! 1601→1970 tick subtraction into `jiff::Timestamp` and rendered as
//! RFC 3339 UTC.
//!
//! Body priority is `PR_HTML` → `PR_RTF_COMPRESSED` → `PR_BODY`. The RTF
//! lane is the bounded MS-OXRTFCP decompressor ([`decompress_rtf`]): the
//! 207-byte initial dictionary in a 4096-byte ring buffer, big-endian
//! dictionary references, an incremental `try_reserve` growth cap, and
//! the format's raw reflected CRC-32 (initial state zero, no final XOR).
//! Decompressed RTF is handed to the markdown lane's anydoc RTF reader,
//! which keeps prose, lists, tables, and hyperlink fields; V1 deliberately
//! does not de-encapsulate MS-OXRTFEX `\fromhtml1` HTML. The algorithm is
//! in-crate rather than the published Microsoft `compressed-rtf` crate
//! because the workspace's zero-new-package rule rules out a new lockfile
//! entry; the protocol's two published examples pin the implementation.

use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom};

use crate::documents_impl::read_bounded_into;

/// The [MS-CFB] compound-file signature.
const CFB_MAGIC: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

/// The CFB header length: always one 512-byte sector, even for version 4
/// (whose sectors start at the second 4096-byte boundary).
const CFB_HEADER_LEN: usize = 512;

/// The directory-entry cap: 50,000 entries, enforced from the directory
/// chain's FAT entries before `cfb` materializes any of them.
pub const MAX_DIRECTORY_ENTRIES: usize = 50_000;

/// `cfb`'s per-stream read buffer: the crate defaults to 1 MiB per stream,
/// which a parse that opens several streams would hold at once. The
/// largest stream this engine reads is a 16 MiB body; an 8 KiB buffer
/// keeps the read loop memory-flat without measurable churn.
const STREAM_BUFFER_MAX: usize = 8 * 1024;

/// The root property table's ceiling. A 2 MiB table is 131,000 entries:
/// far more than a real message, and a hard stop on a table-shaped bomb.
const MAX_PROPERTIES_STREAM_BYTES: usize = 2 * 1024 * 1024;

/// Header strings (subject, sender, display To/Cc) ceiling. 256 KiB is
/// generous for a display string and keeps the property table's own
/// streams small.
const MAX_METADATA_STREAM_BYTES: usize = 256 * 1024;

/// A body stream's ceiling (HTML, compressed RTF, plain text). Matches
/// the decompressed-RTF cap, so the compressed and expanded forms share
/// one memory bound.
const MAX_BODY_STREAM_BYTES: usize = 16 * 1024 * 1024;

/// The uncompressed-RTF hard cap: the incremental `try_reserve` growth in
/// [`decompress_rtf`] never allocates past this.
pub const MAX_RTF_DECOMPRESSED_BYTES: usize = 16 * 1024 * 1024;

/// The cumulative stream-read budget's floor and ceiling. The budget is
/// `min(max(input_len × 4, 8 MiB), 64 MiB)`: a small message may read up
/// to 8 MiB across its streams, a huge one never more than 64 MiB. The
/// factor covers legitimate re-reads and aliasing; the ceiling is the
/// absolute bound one parse may spend.
const MIN_READ_BUDGET: usize = 8 * 1024 * 1024;
const MAX_READ_BUDGET: usize = 64 * 1024 * 1024;
const READ_BUDGET_FACTOR: usize = 4;

/// The CFB header fields the directory guard reads.
const HEADER_MAJOR_VERSION: usize = 26;
const HEADER_BYTE_ORDER: usize = 28;
const HEADER_SECTOR_SHIFT: usize = 30;
const HEADER_NUM_FAT_SECTORS: usize = 44;
const HEADER_FIRST_DIR_SECTOR: usize = 48;
const HEADER_FIRST_DIFAT_SECTOR: usize = 68;
const HEADER_DIFAT: usize = 76;
const HEADER_DIFAT_ENTRIES: usize = 109;

const CFB_FREE_SECTOR: u32 = 0xFFFF_FFFF;
const CFB_END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const CFB_MAX_REGULAR_SECTOR: u32 = 0xFFFF_FFFA;

/// MS-OXMSG property ids the V1 conversion surface reads. The `PidTag*`
/// names are the protocol's own, so a reader can look a value up in
/// [MS-OXPROPS] without a second table.
const PID_TAG_SUBJECT: u16 = 0x0037;
const PID_TAG_CLIENT_SUBMIT_TIME: u16 = 0x0039;
const PID_TAG_SENT_REPRESENTING_NAME: u16 = 0x0042;
const PID_TAG_SENT_REPRESENTING_EMAIL_ADDRESS: u16 = 0x0065;
const PID_TAG_BODY: u16 = 0x1000;
const PID_TAG_RTF_COMPRESSED: u16 = 0x1009;
const PID_TAG_HTML: u16 = 0x1013;
const PID_TAG_SENDER_NAME: u16 = 0x0C1A;
const PID_TAG_SENDER_EMAIL_ADDRESS: u16 = 0x0C1F;
const PID_TAG_DISPLAY_CC: u16 = 0x0E03;
const PID_TAG_DISPLAY_TO: u16 = 0x0E04;
const PID_TAG_MESSAGE_DELIVERY_TIME: u16 = 0x0E06;
const PID_TAG_MESSAGE_CODEPAGE: u16 = 0x3FFD;
const PID_TAG_INTERNET_CODEPAGE: u16 = 0x3FDE;
const PID_TAG_SENDER_SMTP_ADDRESS: u16 = 0x5D01;
const PID_TAG_SENT_REPRESENTING_SMTP_ADDRESS: u16 = 0x5D02;

/// Declared recipient/attachment counts are bounded even on the conversion
/// lane, which does not walk either collection. The structure lane reuses
/// these limits when it materializes the metadata.
pub(crate) const MAX_RECIPIENT_COUNT: u32 = 2_048;
pub(crate) const MAX_ATTACHMENT_COUNT: u32 = 2_048;

/// [MS-OXCDATA] property types this engine reads.
const PT_I2: u16 = 0x0002;
const PT_I4: u16 = 0x0003;
const PT_STRING8: u16 = 0x001E;
const PT_STRING: u16 = 0x001F;
const PT_TIME: u16 = 0x0040;
const PT_BINARY: u16 = 0x0102;

/// `PROPATTR_READABLE`: a property without it MUST NOT be read.
const PROPATTR_READABLE: u32 = 0x0000_0002;

/// [MS-OXRTFCP] 2.1.3.1.1's 207-byte initial dictionary. The compression
/// format seeds a 4096-byte ring buffer with it and starts writing at
/// [`LZFU_INITIAL_WRITE_POSITION`].
const LZFU_INITIAL_DICTIONARY: &[u8; 207] = b"{\\rtf1\\ansi\\mac\\deff0\\deftab720{\\fonttbl;}{\
\\f0\\fnil \\froman \\fswiss \\fmodern \\fscript \\fdecor MS Sans SerifSymbolArialTimes New \
RomanCourier{\\colortbl\\red0\\green0\\blue0\r\n\\par \\pard\\plain\\f0\\fs20\\b\\i\\u\\tab\\tx";
const LZFU_INITIAL_WRITE_POSITION: usize = LZFU_INITIAL_DICTIONARY.len();
const LZFU_DICTIONARY_LEN: usize = 4096;
const LZFU_DICTIONARY_MASK: usize = LZFU_DICTIONARY_LEN - 1;

/// The compressed-RTF header's own fixed fields, each a little-endian
/// `DWORD` ([MS-OXRTFCP] 2.1.3.1.1).
const RTF_HEADER_LEN: usize = 16;
/// `COMPSIZE` counts the compressed data plus the 12 remaining header
/// bytes (`RAWSIZE` + `COMPTYPE` + `CRC`); the stream's total length is
/// therefore `COMPSIZE + 4`.
const RTF_COMPSIZE_HEADER_TAIL: usize = 12;

/// The two [MS-OXRTFCP] `COMPTYPE` values.
const RTF_COMPTYPE_COMPRESSED: &[u8; 4] = b"LZFu";
const RTF_COMPTYPE_UNCOMPRESSED: &[u8; 4] = b"MELA";

/// The FILETIME epoch (1601-01-01T00:00:00Z) to the Unix epoch, in
/// 100-nanosecond ticks.
const FILETIME_TICKS_AT_UNIX_EPOCH: i128 = 116_444_736_000_000_000;

/// Why a `.msg` parse could not run. The messages name the bound or the
/// malformed structure; callers wrap them into the documents surface's
/// `Convert` error with the same text, so a Rust caller sees what the
/// Python payload raises.
#[derive(Debug)]
#[non_exhaustive]
pub enum MsgError {
    /// The bytes are not a CFB container, or carry no MAPI property table.
    NotMsg,
    /// The CFB container is malformed or unreadable.
    Container(std::io::Error),
    /// The directory chain would exceed [`MAX_DIRECTORY_ENTRIES`].
    DirectoryTooLarge { entries: usize },
    /// A stream's declared length exceeds its per-stream ceiling.
    StreamTooLarge {
        stream: String,
        declared: u64,
        ceiling: usize,
    },
    /// The shared cumulative read budget cannot cover another stream.
    ReadBudgetExceeded { remaining: usize, requested: usize },
    /// The property table is missing, truncated, or unreadable.
    CorruptProperties(String),
    /// A property the parse selected is present but its value is
    /// unusable: a missing value stream, a bad body, or an unreadable
    /// property flag.
    Corrupt(String),
    /// The compressed-RTF stream is malformed, over its cap, or fails its
    /// CRC check.
    Rtf(String),
}

impl std::fmt::Display for MsgError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MsgError::NotMsg => f.write_str(
                "not an Outlook .msg file: no MAPI property table (__properties_version1.0)",
            ),
            MsgError::Container(err) => write!(f, "malformed OLE container: {err}"),
            MsgError::DirectoryTooLarge { entries } => write!(
                f,
                "the OLE directory exceeds the {MAX_DIRECTORY_ENTRIES}-entry cap \
                 (at least {entries} entries)"
            ),
            MsgError::StreamTooLarge {
                stream,
                declared,
                ceiling,
            } => write!(
                f,
                "stream {stream:?} declares {declared} bytes, over its {ceiling}-byte ceiling"
            ),
            MsgError::ReadBudgetExceeded {
                remaining,
                requested,
            } => write!(
                f,
                "the message's stream-read budget cannot cover another {requested} bytes \
                 ({remaining} bytes remain)"
            ),
            MsgError::CorruptProperties(what) => {
                write!(f, "malformed MAPI property stream: {what}")
            }
            MsgError::Corrupt(what) => write!(f, "malformed message property: {what}"),
            MsgError::Rtf(what) => write!(f, "malformed compressed RTF: {what}"),
        }
    }
}

impl std::error::Error for MsgError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            MsgError::Container(err) => Some(err),
            _ => None,
        }
    }
}

/// The decoded body of a message. `Html` carries UTF-8 bytes (already
/// decoded through the message's internet codepage) for the HTML engine;
/// `Rtf` carries decompressed RTF for anydoc's RTF reader; `Plain` is the
/// decoded `PR_BODY` text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Body {
    Html(Vec<u8>),
    Rtf(Vec<u8>),
    Plain(String),
    None,
}

/// The message's header fields, already collapsed to one line each.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Header {
    pub subject: Option<String>,
    pub from: Option<String>,
    pub to: Option<String>,
    pub cc: Option<String>,
    pub date: Option<String>,
}

impl Header {
    /// The concise GFM header block: a `#` subject heading, one bold line
    /// per present address field and the date, and a `---` rule before the
    /// body. Only present fields appear. `body_follows` keeps the rule from
    /// trailing an empty body.
    ///
    /// The values are the message's own text: literal `&amp;` and `\`
    /// survive untouched. The plain-text form is rendered separately so
    /// neither the body engine's entity pass nor Markdown escape handling
    /// can corrupt them.
    pub(crate) fn to_markdown(&self, body_follows: bool) -> String {
        let mut fields = Vec::new();
        if let Some(subject) = &self.subject {
            fields.push(format!("# {subject}"));
        }
        if let Some(from) = &self.from {
            fields.push(format!("**From:** {from}"));
        }
        if let Some(to) = &self.to {
            fields.push(format!("**To:** {to}"));
        }
        if let Some(cc) = &self.cc {
            fields.push(format!("**Cc:** {cc}"));
        }
        if let Some(date) = &self.date {
            fields.push(format!("**Date:** {date}"));
        }
        if fields.is_empty() {
            return String::new();
        }
        let mut out = fields.join("\n\n");
        out.push_str("\n\n");
        if body_follows {
            out.push_str("---\n\n");
        }
        out
    }

    /// The header's plain-text form. The values are literal message text,
    /// not Markdown authored by an engine, so this avoids interpreting
    /// their backslashes or punctuation as escapes and formatting.
    pub(crate) fn to_text(&self) -> String {
        let fields = [
            self.subject.as_deref().map(|text| ("", text)),
            self.from.as_deref().map(|text| ("From: ", text)),
            self.to.as_deref().map(|text| ("To: ", text)),
            self.cc.as_deref().map(|text| ("Cc: ", text)),
            self.date.as_deref().map(|text| ("Date: ", text)),
        ];
        let mut out = String::new();
        for (label, value) in fields.into_iter().flatten() {
            if !out.is_empty() {
                out.push_str("\n\n");
            }
            out.push_str(label);
            out.push_str(value);
        }
        if !out.is_empty() {
            out.push('\n');
        }
        out
    }
}

/// One parsed message: the header and the selected body, ready for the
/// documents lane to render. Structured metadata (recipients,
/// attachments) belongs to the structure surface, not this conversion
/// path.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Message {
    pub header: Header,
    pub body: Body,
}

/// The canonical property tag: property id in the low 16 bits, type in
/// the high 16.
const fn property_tag(id: u16, typ: u16) -> u32 {
    ((typ as u32) << 16) | id as u32
}

/// The `__substg1.0_<tag>` stream name for a property tag.
fn substg_stream_name(tag: u32) -> String {
    format!("__substg1.0_{tag:08X}")
}

fn le16(bytes: &[u8], at: usize) -> Option<u16> {
    let end = at.checked_add(2)?;
    let window = bytes.get(at..end)?;
    Some(u16::from_le_bytes([window[0], window[1]]))
}

fn le32(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    let window = bytes.get(at..end)?;
    Some(u32::from_le_bytes([
        window[0], window[1], window[2], window[3],
    ]))
}

/// Read `len` bytes at `offset` from a cursor-backed reader.
fn read_at<R: Read + Seek>(reader: &mut R, offset: u64, len: usize) -> std::io::Result<Vec<u8>> {
    reader.seek(SeekFrom::Start(offset))?;
    let mut buffer = vec![0u8; len];
    reader.read_exact(&mut buffer)?;
    Ok(buffer)
}

/// The file offset of a CFB sector: the header owns the first `sector_size`
/// bytes (512 bytes plus padding for version 4), and sector `id` begins
/// immediately after it.
fn sector_offset(id: u32, sector_size: usize) -> Option<u64> {
    u64::from(id)
        .checked_add(1)?
        .checked_mul(sector_size as u64)
}

/// Read the FAT's sector ids from the header and, when needed, its DIFAT
/// chain. The declared count is bounded by the file's actual sector count,
/// and every DIFAT sector is range- and cycle-checked before it is read.
fn read_fat_sector_ids<R: Read + Seek>(
    reader: &mut R,
    header: &[u8],
    total_sectors: u64,
    sector_size: usize,
    entries_per_fat_sector: usize,
) -> Result<Vec<u32>, MsgError> {
    let malformed = |what: &str| {
        MsgError::Container(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            what.to_string(),
        ))
    };
    let num_fat_sectors = le32(header, HEADER_NUM_FAT_SECTORS).ok_or(MsgError::NotMsg)? as usize;
    if num_fat_sectors as u64 > total_sectors {
        return Err(malformed(
            "the header declares more FAT sectors than the file holds",
        ));
    }
    let mut ids = Vec::new();
    ids.try_reserve_exact(num_fat_sectors)
        .map_err(|_| malformed("the FAT sector list is too large to allocate"))?;
    for slot in 0..num_fat_sectors.min(HEADER_DIFAT_ENTRIES) {
        let id = le32(header, HEADER_DIFAT + 4 * slot).ok_or(MsgError::NotMsg)?;
        if id == CFB_FREE_SECTOR {
            return Err(malformed(
                "the header's DIFAT has a free slot before its FAT sectors",
            ));
        }
        ids.push(id);
    }

    let mut current = le32(header, HEADER_FIRST_DIFAT_SECTOR).ok_or(MsgError::NotMsg)?;
    let mut seen = std::collections::HashSet::new();
    while ids.len() < num_fat_sectors {
        if current > CFB_MAX_REGULAR_SECTOR || u64::from(current) >= total_sectors {
            return Err(malformed(
                "the DIFAT chain ends before all declared FAT sectors are named",
            ));
        }
        if !seen.insert(current) {
            return Err(malformed("the DIFAT chain contains a cycle"));
        }
        let offset = sector_offset(current, sector_size)
            .ok_or_else(|| malformed("the DIFAT sector id overflows the file offset"))?;
        let sector = read_at(reader, offset, sector_size).map_err(MsgError::Container)?;
        for slot in 0..entries_per_fat_sector - 1 {
            if ids.len() == num_fat_sectors {
                break;
            }
            let id = le32(&sector, slot * 4).ok_or_else(|| malformed("truncated DIFAT entry"))?;
            if id == CFB_FREE_SECTOR || id > CFB_MAX_REGULAR_SECTOR {
                return Err(malformed("the DIFAT chain has an invalid FAT sector id"));
            }
            ids.push(id);
        }
        current = le32(&sector, sector_size - 4)
            .ok_or_else(|| malformed("the DIFAT sector has no chain pointer"))?;
    }
    // cfb's permissive open walks the whole DIFAT chain even when NUMFAT
    // is smaller, then reads every named FAT sector before validating the
    // resulting table. Do not let an under-declared chain turn repeated FAT
    // references into an allocation/read amplifier behind this guard.
    if current != CFB_END_OF_CHAIN && current != CFB_FREE_SECTOR {
        return Err(malformed(
            "the DIFAT chain continues after all declared FAT sectors are named",
        ));
    }
    Ok(ids)
}

/// Guard the directory chain before `cfb` opens the container.
///
/// `cfb 0.14`'s `open` reads every directory entry in the chain into a
/// `Vec` before returning, so the entry cap has to be decided from the
/// header's FAT entries, not from a post-open count. The guard walks the
/// directory chain's sector ids (never the entries themselves), using the
/// FAT sector ids in the header's DIFAT, followed by the bounded DIFAT
/// chain when a valid large container places its directory at a sector
/// whose FAT entry is outside that header window. The directory walk stops
/// at the entry cap regardless of how the FAT sectors are reached.
///
/// The crate's own open also validates the FAT and MiniFAT (including a
/// full duplicate-pointee check, which rejects any cycle). The guard also
/// rejects an under-declared DIFAT chain: cfb's permissive open otherwise
/// walks it regardless of NUMFAT and can amplify repeated FAT references
/// before validating the resulting table.
fn check_directory_entries<R: Read + Seek>(reader: &mut R) -> Result<(), MsgError> {
    let header = read_at(reader, 0, CFB_HEADER_LEN).map_err(MsgError::Container)?;
    if header.get(..8) != Some(CFB_MAGIC.as_slice()) {
        return Err(MsgError::NotMsg);
    }
    let major = le16(&header, HEADER_MAJOR_VERSION).ok_or(MsgError::NotMsg)?;
    let byte_order = le16(&header, HEADER_BYTE_ORDER).ok_or(MsgError::NotMsg)?;
    let sector_shift = le16(&header, HEADER_SECTOR_SHIFT).ok_or(MsgError::NotMsg)?;
    // [MS-CFB] 2.2: version 3 uses 512-byte sectors, version 4 uses 4096,
    // and the byte-order mark is always 0xFFFE (little-endian).
    let expected_shift = match major {
        3 => 9,
        4 => 12,
        _ => return Err(MsgError::NotMsg),
    };
    if byte_order != 0xFFFE || sector_shift != expected_shift {
        return Err(MsgError::NotMsg);
    }
    let sector_size = 1usize << sector_shift;
    let entries_per_sector = sector_size / 128;
    let entries_per_fat_sector = sector_size / 4;

    let file_len = reader.seek(SeekFrom::End(0)).map_err(MsgError::Container)?;
    // Sector `i` starts at `(i + 1) * sector_size`, so a file of `L` bytes
    // holds `floor(L / sector_size) - 1` sectors.
    let total_sectors = (file_len / sector_size as u64).saturating_sub(1);
    if total_sectors == 0 {
        return Err(MsgError::NotMsg);
    }

    let fat_sector_ids = read_fat_sector_ids(
        reader,
        &header,
        total_sectors,
        sector_size,
        entries_per_fat_sector,
    )?;
    let first_dir_sector = le32(&header, HEADER_FIRST_DIR_SECTOR).ok_or(MsgError::NotMsg)?;

    if first_dir_sector == CFB_END_OF_CHAIN {
        return Ok(());
    }
    if u64::from(first_dir_sector) >= total_sectors {
        return Err(MsgError::Container(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "the directory chain starts past the end of the file",
        )));
    }

    let mut seen = std::collections::HashSet::new();
    let mut current = first_dir_sector;
    let mut entries = 0usize;
    // A cached FAT sector: the chain walk reads entries from one FAT
    // sector at a time, so one sector's worth of bytes is enough.
    let mut fat_cache: Vec<u8> = Vec::new();
    let mut fat_cache_index: Option<usize> = None;
    loop {
        if u64::from(current) >= total_sectors {
            return Err(MsgError::Container(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the directory chain refers to a sector past the end of the file",
            )));
        }
        if !seen.insert(current) {
            return Err(MsgError::Container(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the directory chain contains a cycle",
            )));
        }
        entries = entries.saturating_add(entries_per_sector);
        if entries > MAX_DIRECTORY_ENTRIES {
            return Err(MsgError::DirectoryTooLarge { entries });
        }
        let fat_index = current as usize / entries_per_fat_sector;
        let Some(&fat_sector_id) = fat_sector_ids.get(fat_index) else {
            return Err(MsgError::Container(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the directory chain's FAT entry is outside the declared FAT",
            )));
        };
        if fat_cache_index != Some(fat_index) {
            let offset = sector_offset(fat_sector_id, sector_size).ok_or_else(|| {
                MsgError::Container(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "the FAT sector id overflows the file offset",
                ))
            })?;
            fat_cache = read_at(reader, offset, sector_size).map_err(MsgError::Container)?;
            fat_cache_index = Some(fat_index);
        }
        let entry_offset = (current as usize % entries_per_fat_sector) * 4;
        let next = le32(&fat_cache, entry_offset).ok_or_else(|| {
            MsgError::Container(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the directory chain's FAT entry is truncated",
            ))
        })?;
        if next == CFB_END_OF_CHAIN {
            return Ok(());
        }
        if next > CFB_MAX_REGULAR_SECTOR {
            return Err(MsgError::Container(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "the directory chain ended in a non-sector FAT value",
            )));
        }
        current = next;
    }
}

/// Apply the directory cap before another OLE consumer (notably anydoc's
/// Office sniffer) opens the same untrusted container without a guard.
pub(crate) fn check_ole_directory(bytes: &[u8]) -> Result<(), MsgError> {
    check_directory_entries(&mut Cursor::new(bytes))
}

/// Open a CFB container behind the directory guard, with a small stream
/// buffer. Every `.msg` open — sniffing, conversion, and later structure
/// extraction — goes through here.
fn open_guarded<R: Read + Seek>(mut reader: R) -> Result<cfb::CompoundFile<R>, MsgError> {
    check_directory_entries(&mut reader)?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(MsgError::Container)?;
    cfb::OpenOptions::new()
        .max_buffer_size(STREAM_BUFFER_MAX)
        .open_with(reader)
        .map_err(MsgError::Container)
}

/// Whether these bytes are an Outlook `.msg` container: a well-formed
/// [MS-CFB] file whose root carries a `__properties_version1.0` stream of
/// at least the 32-byte header. This is the corroborating check that keeps
/// `.doc`/`.xls`/`.ppt`/`EncryptedPackage` OLE containers out of the
/// `Kind::Msg` row; the stream name and its minimum length are the
/// [MS-OXMSG] 2.4.1.1 top-level property-table requirement.
pub(crate) fn is_msg_ole(bytes: &[u8]) -> bool {
    let Ok(container) = open_guarded(Cursor::new(bytes)) else {
        return false;
    };
    // The sniff reads the directory entry, not the stream: a message whose
    // property chain is corrupt is still a message, and claiming one should
    // cost the container parse rather than a property-table read.
    let Ok(entry) = container.entry("__properties_version1.0") else {
        return false;
    };
    // The 32-byte header is the minimum; the conversion lane's property
    // table ceiling is the maximum a real message can have, and a declared
    // length over it is a bomb, not a message.
    entry.is_stream() && (32..=MAX_PROPERTIES_STREAM_BYTES as u64).contains(&entry.len())
}

/// The cumulative stream-read budget, charged once per stream read.
struct ReadBudget {
    remaining: usize,
}

impl ReadBudget {
    fn for_input(input_len: usize) -> Self {
        let scaled = input_len.saturating_mul(READ_BUDGET_FACTOR);
        Self {
            remaining: scaled.clamp(MIN_READ_BUDGET, MAX_READ_BUDGET),
        }
    }

    fn charge(&mut self, bytes: usize) -> Result<(), MsgError> {
        if bytes > self.remaining {
            return Err(MsgError::ReadBudgetExceeded {
                remaining: self.remaining,
                requested: bytes,
            });
        }
        self.remaining -= bytes;
        Ok(())
    }
}

/// The one property-table entry the parser needs: its flags (for the
/// readable bit) and its 8 inline value bytes.
#[derive(Debug)]
struct PropertyEntry {
    flags: u32,
    value: [u8; 8],
}

impl PropertyEntry {
    fn readable(&self) -> bool {
        self.flags & PROPATTR_READABLE != 0
    }

    fn u32_value(&self) -> u32 {
        u32::from_le_bytes([self.value[0], self.value[1], self.value[2], self.value[3]])
    }

    fn u64_value(&self) -> u64 {
        u64::from_le_bytes(self.value)
    }
}

/// The parsed root property table.
#[derive(Debug)]
struct Properties {
    entries: HashMap<u32, PropertyEntry>,
    declared_recipients: u32,
    declared_attachments: u32,
}

impl Properties {
    /// Parse the 32-byte top-level header ([MS-OXMSG] 2.4.1.1) plus 16-byte
    /// entries. A zero tag is unallocated padding and is skipped; duplicate
    /// tags keep the first entry, the spec's one-entry-per-property shape.
    fn parse(bytes: &[u8]) -> Result<Self, MsgError> {
        if bytes.len() < 32 {
            return Err(MsgError::CorruptProperties(format!(
                "the property stream is {} bytes, shorter than its 32-byte header",
                bytes.len()
            )));
        }
        let declared_recipients = le32(bytes, 16).ok_or_else(|| {
            MsgError::CorruptProperties("the 32-byte header has no recipient count".into())
        })?;
        let declared_attachments = le32(bytes, 20).ok_or_else(|| {
            MsgError::CorruptProperties("the 32-byte header has no attachment count".into())
        })?;
        let body = &bytes[32..];
        let (chunks, remainder) = body.as_chunks::<16>();
        if !remainder.is_empty() {
            return Err(MsgError::CorruptProperties(format!(
                "the property stream has a {}-byte trailing partial entry",
                remainder.len()
            )));
        }
        let mut entries = HashMap::with_capacity(chunks.len());
        for entry in chunks {
            // `as_chunks` hands over a fixed 16-byte array: these reads
            // are in-bounds by the type, not by a runtime check.
            let tag = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
            if tag == 0 {
                continue;
            }
            let flags = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
            let mut value = [0u8; 8];
            value.copy_from_slice(&entry[8..16]);
            entries.entry(tag).or_insert(PropertyEntry { flags, value });
        }
        Ok(Self {
            entries,
            declared_recipients,
            declared_attachments,
        })
    }

    /// Conversion does not materialize either collection, so an over-cap
    /// declaration fails closed. The structure surface can instead use the
    /// same parsed counts to bound and report its truncated metadata.
    fn enforce_conversion_entry_caps(&self) -> Result<(), MsgError> {
        for (count, cap, collection) in [
            (self.declared_recipients, MAX_RECIPIENT_COUNT, "recipient"),
            (
                self.declared_attachments,
                MAX_ATTACHMENT_COUNT,
                "attachment",
            ),
        ] {
            if count > cap {
                return Err(MsgError::CorruptProperties(format!(
                    "the declared {collection} count {count} exceeds the {cap}-entry cap"
                )));
            }
        }
        Ok(())
    }

    fn get(&self, tag: u32) -> Option<&PropertyEntry> {
        self.entries.get(&tag)
    }

    /// A `PtypInteger32` (or `PtypInteger16`) property. Codepages are
    /// always 32-bit in practice; the 16-bit arm keeps a writer that used
    /// the narrow type readable.
    fn integer(&self, id: u16) -> Option<u32> {
        if let Some(entry) = self.get(property_tag(id, PT_I4))
            && entry.readable()
        {
            return Some(entry.u32_value());
        }
        let entry = self.get(property_tag(id, PT_I2))?;
        entry
            .readable()
            .then(|| u32::from(u16::from_le_bytes([entry.value[0], entry.value[1]])))
    }

    /// A `PtypTime` property's raw FILETIME ticks. Zero is the protocol's
    /// "no time" sentinel, so it is `None` here rather than a timestamp
    /// the header would print as 1601.
    fn time(&self, id: u16) -> Option<u64> {
        let entry = self.get(property_tag(id, PT_TIME))?;
        entry
            .readable()
            .then(|| entry.u64_value())
            .filter(|ticks| *ticks != 0)
    }
}

/// A bounded stream reader over one opened container. Every read is
/// checked against the stream's own ceiling, the declared length, and the
/// shared cumulative budget before any bytes are buffered.
struct MessageReader<'a> {
    container: cfb::CompoundFile<Cursor<&'a [u8]>>,
    budget: ReadBudget,
}

impl<'a> MessageReader<'a> {
    fn open(bytes: &'a [u8]) -> Result<Self, MsgError> {
        Ok(Self {
            container: open_guarded(Cursor::new(bytes))?,
            budget: ReadBudget::for_input(bytes.len()),
        })
    }

    /// Read one stream by name. `None` means the stream is absent; a
    /// present but over-ceiling, aliased, or short stream is an error,
    /// never a truncated value. `cfb`'s open rejects FAT/MiniFAT cycles and
    /// aliases, bounding chain construction by the container's sector count;
    /// `read_bounded_into` independently caps the bytes yielded here.
    fn read_stream(&mut self, name: &str, ceiling: usize) -> Result<Option<Vec<u8>>, MsgError> {
        let mut stream = match self.container.open_stream(name) {
            Ok(stream) => stream,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(MsgError::Container(err)),
        };
        let declared = stream.len();
        if declared > ceiling as u64 {
            return Err(MsgError::StreamTooLarge {
                stream: name.to_string(),
                declared,
                ceiling,
            });
        }
        let effective = ceiling.min(self.budget.remaining);
        if effective == 0 {
            return Err(MsgError::ReadBudgetExceeded {
                remaining: 0,
                requested: 1,
            });
        }
        let (bytes, over) =
            read_bounded_into(&mut stream, Vec::new(), effective).map_err(MsgError::Container)?;
        if over {
            return Err(MsgError::ReadBudgetExceeded {
                remaining: self.budget.remaining,
                requested: bytes.len(),
            });
        }
        if bytes.len() as u64 != declared {
            return Err(MsgError::Corrupt(format!(
                "stream {name:?} declares {declared} bytes but yielded {}",
                bytes.len()
            )));
        }
        self.budget.charge(bytes.len())?;
        Ok(Some(bytes))
    }

    /// Read a `PtypString`/`PtypString8` property: Unicode first, then the
    /// codepage-encoded spelling. `None` means neither tag is present;
    /// a present tag whose value stream is missing is corrupt.
    fn string_property(
        &mut self,
        properties: &Properties,
        id: u16,
        codepage: u32,
        ceiling: usize,
    ) -> Result<Option<String>, MsgError> {
        for typ in [PT_STRING, PT_STRING8] {
            let tag = property_tag(id, typ);
            let Some(entry) = properties.get(tag) else {
                continue;
            };
            if !entry.readable() {
                return Err(MsgError::Corrupt(format!(
                    "property {id:#06X} is marked unreadable"
                )));
            }
            let name = substg_stream_name(tag);
            let bytes = self.read_stream(&name, ceiling)?.ok_or_else(|| {
                MsgError::Corrupt(format!(
                    "property {id:#06X} has no value stream ({name} is missing)"
                ))
            })?;
            return Ok(non_empty(decode_string(&bytes, typ, codepage)));
        }
        Ok(None)
    }

    /// Read a `PtypBinary` property. `None` means the tag is absent; a
    /// present tag whose value stream is missing is corrupt.
    fn binary_property(
        &mut self,
        properties: &Properties,
        id: u16,
        ceiling: usize,
    ) -> Result<Option<Vec<u8>>, MsgError> {
        let tag = property_tag(id, PT_BINARY);
        let Some(entry) = properties.get(tag) else {
            return Ok(None);
        };
        if !entry.readable() {
            return Err(MsgError::Corrupt(format!(
                "property {id:#06X} is marked unreadable"
            )));
        }
        let name = substg_stream_name(tag);
        self.read_stream(&name, ceiling)?.map(Some).ok_or_else(|| {
            MsgError::Corrupt(format!(
                "property {id:#06X} has no value stream ({name} is missing)"
            ))
        })
    }
}

/// Decode one string value: `PtypString` is UTF-16LE, `PtypString8` goes
/// through the property's codepage. Both are lossy rather than panicking;
/// trailing NULs are the stream terminator, not text.
fn decode_string(bytes: &[u8], typ: u16, codepage: u32) -> String {
    if typ == PT_STRING {
        // A trailing odd byte is not a UTF-16 code unit; drop it rather
        // than turning half a code unit into U+FFFD.
        let even = bytes.len() - bytes.len() % 2;
        let (text, _, _) = encoding_rs::UTF_16LE.decode(&bytes[..even]);
        trim_nul(text.into_owned())
    } else {
        let (text, _, _) = encoding_for_codepage(codepage).decode(bytes);
        trim_nul(text.into_owned())
    }
}

fn trim_nul(mut text: String) -> String {
    while text.ends_with('\0') {
        text.pop();
    }
    if text.starts_with('\u{FEFF}') {
        text.remove(0);
    }
    text
}

fn non_empty(text: String) -> Option<String> {
    (!text.is_empty()).then_some(text)
}

/// Map a Windows code page identifier to its [WHATWG] decoder. The ids are
/// the ones [MS-OXMSG] writers use for `PidTagMessageCodepage` and
/// `PidTagInternetCodepage`; an unknown id falls back to Windows-1252, the
/// protocol's default single-byte codepage.
fn encoding_for_codepage(codepage: u32) -> &'static encoding_rs::Encoding {
    use encoding_rs::*;
    match codepage {
        874 => WINDOWS_874,
        932 => SHIFT_JIS,
        936 => GBK,
        949 => EUC_KR,
        950 => BIG5,
        1200 => UTF_16LE,
        1201 => UTF_16BE,
        1250 => WINDOWS_1250,
        1251 => WINDOWS_1251,
        1252 => WINDOWS_1252,
        1253 => WINDOWS_1253,
        1254 => WINDOWS_1254,
        1255 => WINDOWS_1255,
        1256 => WINDOWS_1256,
        1257 => WINDOWS_1257,
        1258 => WINDOWS_1258,
        10000 => MACINTOSH,
        20127 => UTF_8,
        20866 => KOI8_R,
        21866 => KOI8_U,
        28591 => WINDOWS_1252,
        28592 => ISO_8859_2,
        28593 => ISO_8859_3,
        28594 => ISO_8859_4,
        28595 => ISO_8859_5,
        28596 => ISO_8859_6,
        28597 => ISO_8859_7,
        28598 => ISO_8859_8,
        28599 => WINDOWS_1254,
        28603 => ISO_8859_13,
        28605 => ISO_8859_15,
        50220..=50222 => ISO_2022_JP,
        51932 => EUC_JP,
        54936 => GB18030,
        65001 => UTF_8,
        _ => WINDOWS_1252,
    }
}

/// Collapse a property value to one line: header fields are single-line
/// markdown, and a message's subject/display names may contain CR/LF.
fn one_line(text: String) -> Option<String> {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    non_empty(collapsed)
}

/// A `From:` value from a display name and/or an address. The SMTP
/// address is preferred by the caller; when name and address are the same
/// text (a writer that put the address in both fields), the address is
/// shown once.
fn person_line(name: Option<String>, address: Option<String>) -> Option<String> {
    match (name, address) {
        (Some(name), Some(address)) => {
            if name == address {
                Some(name)
            } else {
                Some(format!("{name} <{address}>"))
            }
        }
        (Some(name), None) => Some(name),
        (None, Some(address)) => Some(address),
        (None, None) => None,
    }
}

/// FILETIME ticks → RFC 3339 UTC, or `None` for the protocol's two
/// no-time sentinels: zero ticks, and a value outside
/// `jiff::Timestamp`'s range.
fn filetime_to_rfc3339(ticks: u64) -> Option<String> {
    if ticks == 0 {
        return None;
    }
    let nanos = (i128::from(ticks) - FILETIME_TICKS_AT_UNIX_EPOCH).checked_mul(100)?;
    jiff::Timestamp::from_nanosecond(nanos)
        .ok()
        .map(|timestamp| timestamp.to_string())
}

/// The raw [MS-OXRTFCP] CRC-32: the reflected IEEE polynomial with an
/// initial state of zero and no final XOR. `crc32fast` complements its
/// state internally, so an all-ones initial state plus a complement is
/// exactly the raw form the format stores.
fn rtf_crc32(bytes: &[u8]) -> u32 {
    let mut hasher = crc32fast::Hasher::new_with_initial(u32::MAX);
    hasher.update(bytes);
    !hasher.finalize()
}

/// Decompress one [MS-OXRTFCP] compressed-RTF value, bounded by
/// [`MAX_RTF_DECOMPRESSED_BYTES`]. The header is validated before any
/// slicing; `LZFu` output grows incrementally and is CRC-checked, `MELA`
/// is passed through as-is (the spec forbids validating its CRC).
pub fn decompress_rtf(data: &[u8]) -> Result<Vec<u8>, MsgError> {
    if data.len() < RTF_HEADER_LEN {
        return Err(MsgError::Rtf(format!(
            "the compression header is {} bytes, shorter than {RTF_HEADER_LEN}",
            data.len()
        )));
    }
    let comp_size = u64::from(u32::from_le_bytes([data[0], data[1], data[2], data[3]]));
    let raw_size = u64::from(u32::from_le_bytes([data[4], data[5], data[6], data[7]]));
    let comp_type = &data[8..12];
    let expected_crc = u32::from_le_bytes([data[12], data[13], data[14], data[15]]);

    if comp_size < RTF_COMPSIZE_HEADER_TAIL as u64 {
        return Err(MsgError::Rtf(format!(
            "COMPSIZE {comp_size} is smaller than the {RTF_COMPSIZE_HEADER_TAIL}-byte \
             header tail it includes"
        )));
    }
    let end = comp_size
        .checked_add(4)
        .ok_or_else(|| MsgError::Rtf("COMPSIZE overflows the stream length".into()))?;
    let end = usize::try_from(end)
        .map_err(|_| MsgError::Rtf("COMPSIZE does not fit the address space".into()))?;
    let contents = data
        .get(RTF_HEADER_LEN..end)
        .ok_or_else(|| MsgError::Rtf("the stream is shorter than COMPSIZE declares".into()))?;
    if end != data.len() {
        return Err(MsgError::Rtf(format!(
            "COMPSIZE accounts for {end} bytes, but the stream is {} bytes",
            data.len()
        )));
    }

    let cap = MAX_RTF_DECOMPRESSED_BYTES;
    if raw_size > cap as u64 {
        return Err(MsgError::Rtf(format!(
            "RAWSIZE {raw_size} exceeds the {cap}-byte decompression cap"
        )));
    }
    let raw_size = raw_size as usize;

    if comp_type == RTF_COMPTYPE_COMPRESSED {
        if rtf_crc32(contents) != expected_crc {
            return Err(MsgError::Rtf(
                "the compressed payload does not match the header's CRC-32".into(),
            ));
        }
        lzfu_decompress(contents, raw_size, cap)
    } else if comp_type == RTF_COMPTYPE_UNCOMPRESSED {
        // MELA is the uncompressed mode: the spec says the CRC MUST be
        // zero and MUST NOT be validated, and a reader may take the whole
        // contents regardless of RAWSIZE.
        if contents.len() > cap {
            return Err(MsgError::Rtf(format!(
                "the uncompressed payload is {} bytes, over the {cap}-byte cap",
                contents.len()
            )));
        }
        Ok(contents.to_vec())
    } else {
        Err(MsgError::Rtf(format!(
            "unknown COMPTYPE {:02X?}",
            comp_type
        )))
    }
}

/// [MS-OXRTFCP] 2.2.3.2's decompression loop: a control byte's bits are
/// consumed low first, a set bit is a big-endian dictionary reference, and
/// a reference whose 12-bit offset equals the write position ends the
/// stream.
fn lzfu_decompress(contents: &[u8], raw_size: usize, cap: usize) -> Result<Vec<u8>, MsgError> {
    let mut dictionary = [0u8; LZFU_DICTIONARY_LEN];
    dictionary[..LZFU_INITIAL_DICTIONARY.len()].copy_from_slice(LZFU_INITIAL_DICTIONARY);
    let mut write_position = LZFU_INITIAL_WRITE_POSITION;
    let mut out: Vec<u8> = Vec::new();
    let limit = raw_size.min(cap);

    let mut at = 0usize;
    let mut terminated = false;
    'outer: while at < contents.len() {
        let control = contents[at];
        at += 1;
        for bit in 0..8 {
            if at >= contents.len() {
                break 'outer;
            }
            if control & (1 << bit) == 0 {
                let literal = contents[at];
                at += 1;
                push_bounded(&mut out, literal, limit)?;
                dictionary[write_position] = literal;
                write_position = (write_position + 1) & LZFU_DICTIONARY_MASK;
                continue;
            }
            let high = contents[at];
            let low = contents.get(at + 1).copied().ok_or_else(|| {
                MsgError::Rtf("the stream ends inside a dictionary reference".into())
            })?;
            at += 2;
            let reference = usize::from(u16::from_be_bytes([high, low]));
            let offset = (reference >> 4) & LZFU_DICTIONARY_MASK;
            let length = (reference & 0x0F) + 2;
            if offset == write_position {
                terminated = true;
                break 'outer;
            }
            let mut read_position = offset;
            for _ in 0..length {
                let byte = dictionary[read_position];
                push_bounded(&mut out, byte, limit)?;
                dictionary[write_position] = byte;
                read_position = (read_position + 1) & LZFU_DICTIONARY_MASK;
                write_position = (write_position + 1) & LZFU_DICTIONARY_MASK;
            }
        }
    }

    if !terminated {
        return Err(MsgError::Rtf(
            "the stream ends before its terminating dictionary reference".into(),
        ));
    }
    if out.len() != raw_size {
        return Err(MsgError::Rtf(format!(
            "the stream produced {} bytes, but RAWSIZE declares {raw_size}",
            out.len()
        )));
    }
    Ok(out)
}

/// Append one decompressed byte, growing by `try_reserve` and refusing the
/// moment the declared (or capped) length is reached. A `Vec::with_capacity`
/// on the attacker's RAWSIZE is the allocation bomb this avoids.
fn push_bounded(out: &mut Vec<u8>, byte: u8, limit: usize) -> Result<(), MsgError> {
    if out.len() >= limit {
        return Err(MsgError::Rtf(format!(
            "decompression exceeds the {limit}-byte declared size"
        )));
    }
    if out.len() == out.capacity() {
        let grow = out.capacity().max(4096).min(limit - out.len());
        out.try_reserve(grow)
            .map_err(|_| MsgError::Rtf("decompression ran out of memory".into()))?;
    }
    out.push(byte);
    Ok(())
}

/// Parse a `.msg` container into the header and body the conversion lane
/// renders.
pub(crate) fn parse(bytes: &[u8]) -> Result<Message, MsgError> {
    let mut reader = MessageReader::open(bytes)?;
    let properties_bytes = reader
        .read_stream("__properties_version1.0", MAX_PROPERTIES_STREAM_BYTES)?
        .ok_or(MsgError::NotMsg)?;
    let properties = Properties::parse(&properties_bytes)?;
    properties.enforce_conversion_entry_caps()?;

    let message_codepage = properties.integer(PID_TAG_MESSAGE_CODEPAGE).unwrap_or(1252);
    let internet_codepage = properties
        .integer(PID_TAG_INTERNET_CODEPAGE)
        .unwrap_or(message_codepage);

    let subject = match reader.string_property(
        &properties,
        PID_TAG_SUBJECT,
        message_codepage,
        MAX_METADATA_STREAM_BYTES,
    )? {
        Some(text) => one_line(text),
        None => None,
    };
    let to = match reader.string_property(
        &properties,
        PID_TAG_DISPLAY_TO,
        message_codepage,
        MAX_METADATA_STREAM_BYTES,
    )? {
        Some(text) => one_line(text),
        None => None,
    };
    let cc = match reader.string_property(
        &properties,
        PID_TAG_DISPLAY_CC,
        message_codepage,
        MAX_METADATA_STREAM_BYTES,
    )? {
        Some(text) => one_line(text),
        None => None,
    };

    let mut from_name = None;
    for id in [PID_TAG_SENT_REPRESENTING_NAME, PID_TAG_SENDER_NAME] {
        if let Some(text) =
            reader.string_property(&properties, id, message_codepage, MAX_METADATA_STREAM_BYTES)?
        {
            from_name = one_line(text);
            break;
        }
    }
    let mut from_address = None;
    for id in [
        PID_TAG_SENT_REPRESENTING_SMTP_ADDRESS,
        PID_TAG_SENDER_SMTP_ADDRESS,
        PID_TAG_SENT_REPRESENTING_EMAIL_ADDRESS,
        PID_TAG_SENDER_EMAIL_ADDRESS,
    ] {
        if let Some(text) =
            reader.string_property(&properties, id, message_codepage, MAX_METADATA_STREAM_BYTES)?
        {
            from_address = one_line(text);
            break;
        }
    }
    let date = properties
        .time(PID_TAG_CLIENT_SUBMIT_TIME)
        .or_else(|| properties.time(PID_TAG_MESSAGE_DELIVERY_TIME))
        .and_then(filetime_to_rfc3339);

    let body = if let Some(html) =
        reader.binary_property(&properties, PID_TAG_HTML, MAX_BODY_STREAM_BYTES)?
    {
        // PR_HTML is a byte string in the internet codepage; decode it
        // once so the HTML engine receives valid UTF-8.
        let (text, _, _) = encoding_for_codepage(internet_codepage).decode(&html);
        Body::Html(trim_nul(text.into_owned()).into_bytes())
    } else if let Some(rtf) =
        reader.binary_property(&properties, PID_TAG_RTF_COMPRESSED, MAX_BODY_STREAM_BYTES)?
    {
        Body::Rtf(decompress_rtf(&rtf)?)
    } else if let Some(text) = reader.string_property(
        &properties,
        PID_TAG_BODY,
        message_codepage,
        MAX_BODY_STREAM_BYTES,
    )? {
        Body::Plain(text)
    } else {
        Body::None
    };

    Ok(Message {
        header: Header {
            subject,
            from: person_line(from_name, from_address),
            to,
            cc,
            date,
        },
        body,
    })
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Deterministic in-memory [MS-OXMSG] fixtures, built through
    //! `cfb`'s own writer so the container is spec-shaped. Shared by this
    //! module's tests and `documents_impl`'s routing tests.

    use std::io::{Cursor, Write};

    use cfb::CompoundFile;

    /// The property flags a readable, writable writer sets.
    pub(crate) const READABLE_WRITABLE: u32 = 0x2 | 0x4;

    fn property_tag(id: u16, typ: u16) -> u32 {
        ((typ as u32) << 16) | id as u32
    }

    fn substg_stream_name(tag: u32) -> String {
        format!("__substg1.0_{tag:08X}")
    }

    /// A UTF-16LE stream value with the protocol's terminating NUL.
    pub(crate) fn utf16le_stream(text: &str) -> Vec<u8> {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&[0, 0]);
        bytes
    }

    /// An incrementally built message.
    #[derive(Default)]
    pub(crate) struct MsgBuilder {
        // 8 reserved, next recipient id, next attachment id, recipient
        // count, attachment count, 8 reserved.
        property_header: [u8; 32],
        entries: Vec<(u32, u32, [u8; 8])>,
        streams: Vec<(String, Vec<u8>)>,
    }

    impl MsgBuilder {
        pub(crate) fn new() -> Self {
            Self::default()
        }

        pub(crate) fn declared_counts(&mut self, recipients: u32, attachments: u32) -> &mut Self {
            self.property_header[16..20].copy_from_slice(&recipients.to_le_bytes());
            self.property_header[20..24].copy_from_slice(&attachments.to_le_bytes());
            self
        }

        fn variable(&mut self, id: u16, typ: u16, value: Vec<u8>, flags: u32) -> &mut Self {
            let tag = property_tag(id, typ);
            self.entries.push((tag, flags, [0u8; 8]));
            self.streams.push((substg_stream_name(tag), value));
            self
        }

        /// A `PtypString` property.
        pub(crate) fn string(&mut self, id: u16, text: &str) -> &mut Self {
            self.variable(
                id,
                super::PT_STRING,
                utf16le_stream(text),
                READABLE_WRITABLE,
            )
        }

        /// A `PtypString8` property with caller-supplied raw bytes.
        pub(crate) fn string8(&mut self, id: u16, bytes: &[u8]) -> &mut Self {
            let mut value = bytes.to_vec();
            value.push(0);
            self.variable(id, super::PT_STRING8, value, READABLE_WRITABLE)
        }

        /// A `PtypBinary` property.
        pub(crate) fn binary(&mut self, id: u16, bytes: &[u8]) -> &mut Self {
            self.variable(id, super::PT_BINARY, bytes.to_vec(), READABLE_WRITABLE)
        }

        /// A `PtypInteger32` property.
        pub(crate) fn integer(&mut self, id: u16, value: u32) -> &mut Self {
            let mut inline = [0u8; 8];
            inline[..4].copy_from_slice(&value.to_le_bytes());
            self.entries
                .push((property_tag(id, super::PT_I4), READABLE_WRITABLE, inline));
            self
        }

        /// A `PtypTime` property.
        pub(crate) fn time(&mut self, id: u16, ticks: u64) -> &mut Self {
            self.entries.push((
                property_tag(id, super::PT_TIME),
                READABLE_WRITABLE,
                ticks.to_le_bytes(),
            ));
            self
        }

        /// A raw property entry (for odd types, flags, and unreadable
        /// properties).
        pub(crate) fn raw_entry(
            &mut self,
            id: u16,
            typ: u16,
            flags: u32,
            value: [u8; 8],
        ) -> &mut Self {
            self.entries.push((property_tag(id, typ), flags, value));
            self
        }

        /// A raw stream, at any path (a nested path creates the parent
        /// storage through `cfb`'s path handling only if it already
        /// exists; callers that need a storage add it explicitly).
        pub(crate) fn raw_stream(&mut self, name: &str, bytes: &[u8]) -> &mut Self {
            self.streams.push((name.to_string(), bytes.to_vec()));
            self
        }

        /// A nested attachment storage holding one stream, for the
        /// metadata-only non-read tests.
        pub(crate) fn attachment_storage(
            &mut self,
            index: u32,
            stream: &str,
            bytes: &[u8],
        ) -> &mut Self {
            let storage = format!("__attach_version1.0_#{index:08X}");
            self.streams.push((storage.clone(), Vec::new()));
            self.streams
                .push((format!("{storage}/{stream}"), bytes.to_vec()));
            self
        }

        fn property_stream(&self) -> Vec<u8> {
            let mut out = self.property_header.to_vec();
            for (tag, flags, value) in &self.entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(value);
            }
            out
        }

        /// Build the CFB v3 container. The properties stream is always
        /// present (even with no entries) because [MS-OXMSG] requires it.
        pub(crate) fn build(&self) -> Vec<u8> {
            let mut compound: CompoundFile<Cursor<Vec<u8>>> =
                CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))
                    .expect("an in-memory CFB v3 writer is infallible");
            {
                let mut stream = compound
                    .create_stream("__properties_version1.0")
                    .expect("the property stream name is valid");
                stream
                    .write_all(&self.property_stream())
                    .expect("writing to an in-memory CFB stream succeeds");
                stream
                    .flush()
                    .expect("flushing an in-memory CFB stream succeeds");
            }
            for (name, bytes) in &self.streams {
                if name.starts_with("__attach_version1.0_#") && !name.contains('/') {
                    compound
                        .create_storage(name)
                        .expect("the attachment storage name is valid");
                    continue;
                }
                let mut stream = compound
                    .create_stream(name)
                    .expect("the fixture stream path is valid");
                stream
                    .write_all(bytes)
                    .expect("writing to an in-memory CFB stream succeeds");
                stream
                    .flush()
                    .expect("flushing an in-memory CFB stream succeeds");
            }
            compound.into_inner().into_inner()
        }
    }

    /// The official [MS-OXRTFCP] 3.1.1 Example 1 stream: a `LZFu` payload
    /// whose 33 compressed bytes expand to
    /// `{\rtf1\ansi\ansicpg1252\pard hello world}\r\n`.
    pub(crate) const MS_OXRTFCP_EXAMPLE_1: &[u8] = &[
        0x2d, 0x00, 0x00, 0x00, 0x2b, 0x00, 0x00, 0x00, 0x4c, 0x5a, 0x46, 0x75, 0xf1, 0xc5, 0xc7,
        0xa7, 0x03, 0x00, 0x0a, 0x00, 0x72, 0x63, 0x70, 0x67, 0x31, 0x32, 0x35, 0x42, 0x32, 0x0a,
        0xf3, 0x20, 0x68, 0x65, 0x6c, 0x09, 0x00, 0x20, 0x62, 0x77, 0x05, 0xb0, 0x6c, 0x64, 0x7d,
        0x0a, 0x80, 0x0f, 0xa0,
    ];

    /// The official [MS-OXRTFCP] 3.1.2 Example 2 stream: a `LZFu`
    /// reference that crosses the write position, expanding to
    /// `{\rtf1 WXYZWXYZWXYZWXYZWXYZ}`.
    pub(crate) const MS_OXRTFCP_EXAMPLE_2: &[u8] = &[
        0x1a, 0x00, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x4c, 0x5a, 0x46, 0x75, 0xe2, 0xd4, 0x4b,
        0x51, 0x41, 0x00, 0x04, 0x20, 0x57, 0x58, 0x59, 0x5a, 0x0d, 0x6e, 0x7d, 0x01, 0x0e, 0xb0,
    ];

    /// The published Example 1 output.
    pub(crate) const MS_OXRTFCP_EXAMPLE_1_OUTPUT: &[u8] =
        b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n";

    /// The published Example 2 output.
    pub(crate) const MS_OXRTFCP_EXAMPLE_2_OUTPUT: &[u8] = b"{\\rtf1 WXYZWXYZWXYZWXYZWXYZ}";

    /// Sever a regular (non-mini) stream's FAT chain at its first sector by
    /// locating `marker` at a sector boundary and marking that sector free.
    /// A parser that reads the stream afterwards fails; one that never
    /// opens it is unaffected. Used by the metadata-only attachment tests.
    pub(crate) fn sever_stream_chain(bytes: &mut [u8], marker: &[u8]) -> bool {
        let Some(at) = find_subslice(bytes, marker) else {
            return false;
        };
        const SECTOR: usize = 512;
        if at < SECTOR || at % SECTOR != 0 {
            return false;
        }
        let sector = (at / SECTOR - 1) as u32;
        let header = &bytes[..SECTOR];
        let Some(fat_sector_id) =
            super::le32(header, super::HEADER_DIFAT + 4 * (sector as usize / 128))
        else {
            return false;
        };
        if fat_sector_id == super::CFB_FREE_SECTOR {
            return false;
        }
        let at = SECTOR * (fat_sector_id as usize + 1) + (sector as usize % 128) * 4;
        if at + 4 > bytes.len() {
            return false;
        }
        bytes[at..at + 4].copy_from_slice(&super::CFB_FREE_SECTOR.to_le_bytes());
        true
    }

    pub(crate) fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
        if needle.is_empty() {
            return Some(0);
        }
        haystack
            .windows(needle.len())
            .position(|window| window == needle)
    }

    /// An uncompressed (`MELA`) stream wrapping raw RTF.
    pub(crate) fn mela_stream(rtf: &[u8]) -> Vec<u8> {
        let comp_size = (rtf.len() + 12) as u32;
        let mut out = Vec::with_capacity(rtf.len() + 16);
        out.extend_from_slice(&comp_size.to_le_bytes());
        out.extend_from_slice(&(rtf.len() as u32).to_le_bytes());
        out.extend_from_slice(b"MELA");
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(rtf);
        out
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write;

    use super::fixtures::*;
    use super::*;

    #[test]
    fn the_directory_entry_cap_admits_exactly_fifty_thousand_entries() {
        // 12,500 four-entry v3 sectors is exactly the 50,000-entry cap;
        // 12,501 is the first refusing chain.
        let mut allowed = Cursor::new(directory_chain_fixture(12_500));
        check_directory_entries(&mut allowed).expect("50,000 entries are within the cap");
        let mut refused = Cursor::new(directory_chain_fixture(12_501));
        let err = check_directory_entries(&mut refused).unwrap_err();
        assert!(
            matches!(err, MsgError::DirectoryTooLarge { .. }),
            "got {err:?}"
        );
        assert!(err.to_string().contains("50000"), "{err}");
    }

    #[test]
    fn the_directory_cap_is_enforced_before_cfb_materializes_the_directory() {
        // The fixture's 6.4 MiB of directory sectors is the bulk of the
        // file; the guard must reject from the header and FAT entries
        // without reading them.
        let bytes = directory_chain_fixture(12_501);
        assert!(bytes.len() > 6 * 1024 * 1024);
        let mut reader = CountingReader::new(Cursor::new(bytes));
        let Err(err) = open_guarded(&mut reader) else {
            panic!("the directory bomb must be refused");
        };
        assert!(
            matches!(err, MsgError::DirectoryTooLarge { .. }),
            "got {err:?}"
        );
        assert!(
            reader.bytes_read < 256 * 1024,
            "the guard read {} bytes: it must stop before the directory entries",
            reader.bytes_read
        );
    }

    #[test]
    fn an_underdeclared_difat_chain_is_refused_before_cfb_rereads_fat_sectors() {
        const SECTOR: usize = 512;
        const EXTRA_DIFAT_SECTORS: usize = 16;
        let mut bytes = directory_chain_fixture(1);
        let first_difat = (bytes.len() / SECTOR - 1) as u32;
        bytes.resize(bytes.len() + EXTRA_DIFAT_SECTORS * SECTOR, 0);
        bytes[HEADER_FIRST_DIFAT_SECTOR..HEADER_FIRST_DIFAT_SECTOR + 4]
            .copy_from_slice(&first_difat.to_le_bytes());
        bytes[72..76].copy_from_slice(&(EXTRA_DIFAT_SECTORS as u32).to_le_bytes());
        // cfb reads every non-free header slot, irrespective of NUMFAT.
        for slot in 1..HEADER_DIFAT_ENTRIES {
            let at = HEADER_DIFAT + slot * 4;
            bytes[at..at + 4].copy_from_slice(&0u32.to_le_bytes());
        }
        for index in 0..EXTRA_DIFAT_SECTORS {
            let sector = first_difat as usize + index;
            let at = SECTOR * (sector + 1);
            // Keep the final entry non-zero so cfb's permissive trailing-zero
            // cleanup cannot hide the repeated FAT references.
            bytes[at + 126 * 4..at + 127 * 4].copy_from_slice(&1u32.to_le_bytes());
            let next = if index + 1 == EXTRA_DIFAT_SECTORS {
                CFB_END_OF_CHAIN
            } else {
                sector as u32 + 1
            };
            bytes[at + 127 * 4..at + SECTOR].copy_from_slice(&next.to_le_bytes());
        }

        let mut reader = CountingReader::new(Cursor::new(bytes));
        let Err(err) = open_guarded(&mut reader) else {
            panic!("an under-declared DIFAT chain must be refused");
        };
        assert!(
            err.to_string()
                .contains("continues after all declared FAT sectors"),
            "{err}"
        );
        assert!(
            reader.bytes_read < 64 * 1024,
            "the guard allowed cfb to perform {} bytes of repeated FAT reads",
            reader.bytes_read
        );
    }

    #[test]
    fn sniffing_rejects_an_over_cap_directory_before_office_detection() {
        let mut bytes = directory_chain_fixture(12_501);
        let fat_sectors = le32(&bytes, HEADER_NUM_FAT_SECTORS).unwrap() as usize;
        let directory = CFB_HEADER_LEN * (fat_sectors + 1);
        write_directory_entry(&mut bytes[directory..], "Root Entry", 5, 1);
        write_directory_entry(&mut bytes[directory + 128..], "WordDocument", 2, u32::MAX);

        // Without the message guard running first, anydoc materializes the
        // whole directory and claims this container as a Word document.
        assert_eq!(crate::documents_impl::sniff(&bytes), None);
    }

    #[test]
    fn a_directory_whose_fat_is_beyond_the_header_difat_still_sniffs() {
        let mut bytes = directory_chain_fixture_with_gap(1, 14_000);
        assert!(le32(&bytes, HEADER_NUM_FAT_SECTORS).unwrap() > 109);
        let first_directory = le32(&bytes, HEADER_FIRST_DIR_SECTOR).unwrap() as usize;
        let directory = CFB_HEADER_LEN * (first_directory + 1);
        write_directory_entry(&mut bytes[directory..], "Root Entry", 5, 1);
        write_directory_entry(&mut bytes[directory + 128..], "WordDocument", 2, u32::MAX);

        check_ole_directory(&bytes).unwrap();
        open_guarded(Cursor::new(&bytes)).unwrap();
        assert_eq!(crate::documents_impl::sniff(&bytes), Some("doc"));
    }

    #[test]
    fn the_read_budget_is_scaled_to_the_input_and_capped() {
        assert_eq!(ReadBudget::for_input(0).remaining, MIN_READ_BUDGET);
        assert_eq!(
            ReadBudget::for_input(1024).remaining,
            MIN_READ_BUDGET,
            "a tiny input still gets the floor"
        );
        assert_eq!(
            ReadBudget::for_input(4 * 1024 * 1024).remaining,
            16 * 1024 * 1024
        );
        assert_eq!(
            ReadBudget::for_input(1024 * 1024 * 1024).remaining,
            MAX_READ_BUDGET,
            "the cap wins over the factor"
        );
        let mut budget = ReadBudget { remaining: 10 };
        budget.charge(10).expect("the exact budget fits");
        assert!(matches!(
            budget.charge(1),
            Err(MsgError::ReadBudgetExceeded { .. })
        ));
    }

    #[test]
    fn the_published_lzfu_examples_decompress_byte_for_byte() {
        assert_eq!(
            decompress_rtf(MS_OXRTFCP_EXAMPLE_1).unwrap(),
            MS_OXRTFCP_EXAMPLE_1_OUTPUT
        );
        assert_eq!(
            decompress_rtf(MS_OXRTFCP_EXAMPLE_2).unwrap(),
            MS_OXRTFCP_EXAMPLE_2_OUTPUT
        );
    }

    #[test]
    fn a_bad_lzfu_crc_fails_closed() {
        let mut corrupted = MS_OXRTFCP_EXAMPLE_1.to_vec();
        corrupted[12] ^= 0xFF;
        let err = decompress_rtf(&corrupted).unwrap_err();
        assert!(matches!(err, MsgError::Rtf(_)), "got {err:?}");
        assert!(err.to_string().contains("CRC-32"), "{err}");
    }

    #[test]
    fn malformed_rtf_headers_fail_closed() {
        // Shorter than the 16-byte header.
        assert!(decompress_rtf(&MS_OXRTFCP_EXAMPLE_1[..15]).is_err());
        // COMPSIZE smaller than the 12-byte header tail it includes.
        let mut tiny = MS_OXRTFCP_EXAMPLE_1.to_vec();
        tiny[..4].copy_from_slice(&11u32.to_le_bytes());
        assert!(decompress_rtf(&tiny).is_err());
        // COMPSIZE claims more than the stream carries.
        let mut truncated = MS_OXRTFCP_EXAMPLE_1.to_vec();
        let comp_size =
            u32::from_le_bytes([truncated[0], truncated[1], truncated[2], truncated[3]]);
        truncated[..4].copy_from_slice(&(comp_size + 1).to_le_bytes());
        assert!(decompress_rtf(&truncated).is_err());
        // COMPSIZE must account for the whole stream, not a valid prefix.
        let mut trailing = MS_OXRTFCP_EXAMPLE_1.to_vec();
        trailing.push(0);
        assert!(decompress_rtf(&trailing).is_err());
        // A literal run that produces RAWSIZE bytes still needs ENDRUN.
        let contents = [0x00, b'A'];
        let mut missing_end = Vec::new();
        missing_end.extend_from_slice(&14u32.to_le_bytes());
        missing_end.extend_from_slice(&1u32.to_le_bytes());
        missing_end.extend_from_slice(b"LZFu");
        missing_end.extend_from_slice(&rtf_crc32(&contents).to_le_bytes());
        missing_end.extend_from_slice(&contents);
        assert!(decompress_rtf(&missing_end).is_err());
        // Padding after ENDRUN is part of CONTENTS and its CRC, not trailing data.
        let mut padded = MS_OXRTFCP_EXAMPLE_1.to_vec();
        padded.push(0);
        padded[..4].copy_from_slice(&(comp_size + 1).to_le_bytes());
        let crc = rtf_crc32(&padded[16..]);
        padded[12..16].copy_from_slice(&crc.to_le_bytes());
        assert_eq!(
            decompress_rtf(&padded).unwrap(),
            MS_OXRTFCP_EXAMPLE_1_OUTPUT
        );
        // An unknown COMPTYPE.
        let mut unknown = MS_OXRTFCP_EXAMPLE_1.to_vec();
        unknown[8..12].copy_from_slice(b"ZZZZ");
        assert!(decompress_rtf(&unknown).is_err());
    }

    #[test]
    fn a_four_gigabyte_rawsize_bomb_is_refused_before_allocating() {
        let mut bomb = MS_OXRTFCP_EXAMPLE_1.to_vec();
        bomb[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let err = decompress_rtf(&bomb).unwrap_err();
        assert!(matches!(err, MsgError::Rtf(_)), "got {err:?}");
        assert!(err.to_string().contains("decompression cap"), "{err}");
    }

    #[test]
    fn mela_passes_uncompressed_rtf_through_without_a_crc_check() {
        let rtf = b"{\\rtf1\\ansi Tom & Jerry\\par}";
        let stream = mela_stream(rtf);
        assert_eq!(decompress_rtf(&stream).unwrap(), rtf);
        // A nonzero CRC is not validated in the uncompressed mode.
        let mut nonzero = stream.clone();
        nonzero[12..16].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(decompress_rtf(&nonzero).unwrap(), rtf);
    }

    #[test]
    fn filetime_decodes_sentinels_and_rejects_out_of_range_values() {
        assert_eq!(filetime_to_rfc3339(0), None);
        assert_eq!(
            filetime_to_rfc3339(116_444_736_000_000_000),
            Some("1970-01-01T00:00:00Z".into())
        );
        assert_eq!(
            filetime_to_rfc3339(1),
            Some("1601-01-01T00:00:00.0000001Z".into())
        );
        // 2026-12-07T16:26:35Z, in FILETIME ticks.
        assert_eq!(
            filetime_to_rfc3339(134_411_343_950_000_000),
            Some("2026-12-07T16:26:35Z".into())
        );
        assert_eq!(filetime_to_rfc3339(u64::MAX), None);
    }

    #[test]
    fn the_codepage_map_covers_the_protocol_vocabulary_and_defaults_to_1252() {
        assert_eq!(encoding_for_codepage(1252).name(), "windows-1252");
        assert_eq!(encoding_for_codepage(65001).name(), "UTF-8");
        assert_eq!(encoding_for_codepage(932).name(), "Shift_JIS");
        assert_eq!(encoding_for_codepage(936).name(), "GBK");
        assert_eq!(encoding_for_codepage(949).name(), "EUC-KR");
        assert_eq!(encoding_for_codepage(950).name(), "Big5");
        assert_eq!(encoding_for_codepage(28591).name(), "windows-1252");
        assert_eq!(encoding_for_codepage(28592).name(), "ISO-8859-2");
        assert_eq!(encoding_for_codepage(28603).name(), "ISO-8859-13");
        assert_eq!(encoding_for_codepage(28605).name(), "ISO-8859-15");
        for unassigned in [28600, 28601, 28604] {
            assert_eq!(encoding_for_codepage(unassigned).name(), "windows-1252");
        }
        assert_eq!(encoding_for_codepage(0xDEAD).name(), "windows-1252");
    }

    #[test]
    fn a_trailing_partial_property_entry_fails_closed() {
        // A property stream is a 32-byte header plus whole 16-byte entries;
        // a leftover byte is corruption, not padding to ignore.
        let err = Properties::parse(&[0u8; 33]).unwrap_err();
        assert!(matches!(err, MsgError::CorruptProperties(_)), "got {err:?}");
        assert!(err.to_string().contains("partial entry"), "{err}");
    }

    #[test]
    fn conversion_refuses_over_cap_declared_recipient_and_attachment_counts() {
        for (recipients, attachments) in [(2_049, 0), (0, 2_049)] {
            let bytes = MsgBuilder::new()
                .declared_counts(recipients, attachments)
                .build();
            let err = parse(&bytes).unwrap_err();
            assert!(matches!(err, MsgError::CorruptProperties(_)), "got {err:?}");
            assert!(err.to_string().contains("2048"), "{err}");
        }

        let at_cap = MsgBuilder::new().declared_counts(2_048, 2_048).build();
        parse(&at_cap).expect("the declared count caps are inclusive");
    }

    #[test]
    fn utf16_decode_is_lossy_and_drops_an_odd_trailing_byte() {
        // "A" plus an unpaired high surrogate: U+FFFD, never a panic.
        assert_eq!(
            decode_string(&[0x41, 0x00, 0x00, 0xD8], PT_STRING, 1252),
            "A\u{FFFD}"
        );
        // A trailing odd byte is not a code unit.
        assert_eq!(decode_string(&[0x41, 0x00, 0x42], PT_STRING, 1252), "A");
        // The stream terminator is not text.
        assert_eq!(
            decode_string(&utf16le_stream("Subject"), PT_STRING, 1252),
            "Subject"
        );
    }

    #[test]
    fn a_minimal_message_parses_its_header_and_body() {
        let bytes = MsgBuilder::new()
            .string(PID_TAG_SUBJECT, "Quarterly & <numbers>")
            .string(PID_TAG_SENT_REPRESENTING_NAME, "Alice & Bob")
            .string(PID_TAG_SENT_REPRESENTING_SMTP_ADDRESS, "alice@example.com")
            .string(PID_TAG_DISPLAY_TO, "Bob <bob@example.com>")
            .string(PID_TAG_DISPLAY_CC, "Carol")
            .time(PID_TAG_CLIENT_SUBMIT_TIME, 134_411_343_950_000_000)
            .string(PID_TAG_BODY, "Hello, world.")
            .build();
        let message = parse(&bytes).expect("a well-formed message parses");
        assert_eq!(
            message.header,
            Header {
                subject: Some("Quarterly & <numbers>".into()),
                from: Some("Alice & Bob <alice@example.com>".into()),
                to: Some("Bob <bob@example.com>".into()),
                cc: Some("Carol".into()),
                date: Some("2026-12-07T16:26:35Z".into()),
            }
        );
        assert_eq!(message.body, Body::Plain("Hello, world.".into()));
        assert!(is_msg_ole(&bytes));
    }

    #[test]
    fn the_body_priority_is_html_then_rtf_then_plain() {
        let html = b"<p>from html</p>";
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_HTML, html)
            .binary(PID_TAG_RTF_COMPRESSED, MS_OXRTFCP_EXAMPLE_1)
            .string(PID_TAG_BODY, "from plain")
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html(html.to_vec()),
            "PR_HTML wins"
        );

        let bytes = MsgBuilder::new()
            .binary(PID_TAG_RTF_COMPRESSED, MS_OXRTFCP_EXAMPLE_1)
            .string(PID_TAG_BODY, "from plain")
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Rtf(MS_OXRTFCP_EXAMPLE_1_OUTPUT.to_vec()),
            "PR_RTF_COMPRESSED wins over PR_BODY"
        );

        let bytes = MsgBuilder::new().string(PID_TAG_BODY, "from plain").build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Plain("from plain".into())
        );
    }

    #[test]
    fn cp1252_and_shift_jis_plain_bodies_decode_through_their_codepage() {
        let cp1252 = MsgBuilder::new()
            .integer(PID_TAG_MESSAGE_CODEPAGE, 1252)
            .string8(PID_TAG_BODY, b"caf\xe9")
            .build();
        assert_eq!(parse(&cp1252).unwrap().body, Body::Plain("café".into()));

        let shift_jis = MsgBuilder::new()
            .integer(PID_TAG_MESSAGE_CODEPAGE, 932)
            .string8(PID_TAG_BODY, b"\x93\xfa\x96\x7b")
            .build();
        assert_eq!(parse(&shift_jis).unwrap().body, Body::Plain("日本".into()));
    }

    #[test]
    fn windows_iso_string8_bodies_use_their_assigned_decoders() {
        // CP28603 is ISO-8859-13: D0 is LATIN CAPITAL LETTER S WITH CARON.
        // CP28605 is ISO-8859-15: D7 is the multiplication sign. These bytes
        // decode differently under ISO-8859-14 and ISO-8859-16 respectively.
        for (codepage, encoded, expected) in
            [(28_603, &[0xD0][..], "Š"), (28_605, &[0xD7][..], "×")]
        {
            let bytes = MsgBuilder::new()
                .integer(PID_TAG_MESSAGE_CODEPAGE, codepage)
                .string8(PID_TAG_BODY, encoded)
                .build();
            assert_eq!(parse(&bytes).unwrap().body, Body::Plain(expected.into()));
        }
    }

    #[test]
    fn big_endian_utf16_string8_body_uses_its_declared_byte_order() {
        let bytes = MsgBuilder::new()
            .integer(PID_TAG_MESSAGE_CODEPAGE, 1201)
            .raw_entry(PID_TAG_BODY, PT_STRING8, READABLE_WRITABLE, [0u8; 8])
            .raw_stream("__substg1.0_001E1000", &[0x00, 0x41, 0x00, 0x00])
            .build();
        assert_eq!(parse(&bytes).unwrap().body, Body::Plain("A".into()));
    }

    #[test]
    fn an_html_body_decodes_through_the_internet_codepage() {
        let bytes = MsgBuilder::new()
            .integer(PID_TAG_INTERNET_CODEPAGE, 1252)
            .binary(PID_TAG_HTML, b"<p>caf\xe9</p>")
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html(b"<p>caf\xc3\xa9</p>".to_vec())
        );
    }

    #[test]
    fn a_mela_body_decompresses_through_the_same_lane() {
        let rtf = b"{\\rtf1\\ansi uncompressed body}";
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_RTF_COMPRESSED, &mela_stream(rtf))
            .build();
        assert_eq!(parse(&bytes).unwrap().body, Body::Rtf(rtf.to_vec()));
    }

    #[test]
    fn a_corrupted_selected_body_fails_closed() {
        // The RTF entry exists but its value stream is missing.
        let bytes = MsgBuilder::new()
            .raw_entry(
                PID_TAG_RTF_COMPRESSED,
                PT_BINARY,
                READABLE_WRITABLE,
                [0u8; 8],
            )
            .build();
        let err = parse(&bytes).unwrap_err();
        assert!(matches!(err, MsgError::Corrupt(_)), "got {err:?}");
        assert!(err.to_string().contains("no value stream"), "{err}");
    }

    #[test]
    fn an_unreadable_property_is_refused_rather_than_silently_skipped() {
        let bytes = MsgBuilder::new()
            .raw_entry(PID_TAG_SUBJECT, PT_STRING, 0x4, [0u8; 8])
            .raw_stream("__substg1.0_0037001F", &utf16le_stream("hidden"))
            .build();
        let err = parse(&bytes).unwrap_err();
        assert!(matches!(err, MsgError::Corrupt(_)), "got {err:?}");
        assert!(err.to_string().contains("unreadable"), "{err}");
    }

    #[test]
    fn over_ceiling_streams_are_refused_by_declared_size() {
        let bytes = MsgBuilder::new()
            .string(PID_TAG_BODY, &"x".repeat(MAX_BODY_STREAM_BYTES / 2 + 1))
            .build();
        let err = parse(&bytes).unwrap_err();
        assert!(
            matches!(err, MsgError::StreamTooLarge { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn a_non_message_ole_container_is_not_a_message() {
        let bytes = MsgBuilder::new().build();
        assert!(is_msg_ole(&bytes));

        // A CFB file whose root has no property table.
        let mut compound: cfb::CompoundFile<Cursor<Vec<u8>>> =
            cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))
                .unwrap();
        {
            let mut stream = compound.create_stream("WordDocument").unwrap();
            stream.write_all(b"not a message").unwrap();
        }
        let word = compound.into_inner().into_inner();
        assert!(!is_msg_ole(&word));
        assert!(matches!(parse(&word), Err(MsgError::NotMsg)));
    }

    #[test]
    fn a_stream_that_lies_about_its_size_fails_before_unbounded_allocation() {
        // Declare a four-gigabyte property stream. The reader must refuse
        // on the declared size, never reserve it.
        let mut bytes = MsgBuilder::new().build();
        let patched = patch_stream_declared_size(
            &mut bytes,
            "__properties_version1.0",
            u64::from(u32::MAX) * 2,
        );
        assert!(patched, "the fixture's directory entry is patchable");
        let err = parse(&bytes).unwrap_err();
        assert!(
            matches!(err, MsgError::StreamTooLarge { .. }),
            "got {err:?}"
        );
    }

    #[test]
    fn a_non_first_fat_cycle_is_refused_before_cfb_walks_it() {
        // `cfb 0.14`'s chain walker only notices a return to the *first*
        // sector; A -> B -> C -> B would make it push sector ids forever.
        // Its open's full duplicate-pointee FAT validation must reject the
        // container before any stream chain is built.
        let body = "x".repeat(8192);
        let mut bytes = MsgBuilder::new().string(PID_TAG_BODY, &body).build();
        let name = substg_stream_name(property_tag(PID_TAG_BODY, PT_STRING));
        let (start, size) = stream_location(&bytes, &name).expect("the body stream is locatable");
        assert!(size > 4096, "the body stream must be regular-FAT sized");
        assert!(patch_fat_entry(&mut bytes, start + 2, start + 1));
        let err = parse(&bytes).unwrap_err();
        assert!(matches!(err, MsgError::Container(_)), "got {err:?}");
        assert!(
            err.to_string().contains("pointed to twice") || err.to_string().contains("cycle"),
            "{err}"
        );
    }

    // --- fixture helpers ------------------------------------------------

    /// Write one minimal directory entry into a hand-built CFB fixture.
    fn write_directory_entry(entry: &mut [u8], name: &str, obj_type: u8, child: u32) {
        entry[..128].fill(0);
        let mut name_len = 2u16;
        for (index, unit) in name.encode_utf16().enumerate() {
            entry[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
            name_len += 2;
        }
        entry[64..66].copy_from_slice(&name_len.to_le_bytes());
        entry[66] = obj_type;
        entry[67] = 1; // black
        entry[68..72].copy_from_slice(&u32::MAX.to_le_bytes());
        entry[72..76].copy_from_slice(&u32::MAX.to_le_bytes());
        entry[76..80].copy_from_slice(&child.to_le_bytes());
        entry[116..120].copy_from_slice(&CFB_END_OF_CHAIN.to_le_bytes());
    }

    /// A hand-built CFB v3 with a directory chain of `dir_sectors` sectors
    /// (four 128-byte entries each) and no valid entries: enough for the
    /// cap's arithmetic, never opened by the guard.
    fn directory_chain_fixture(dir_sectors: usize) -> Vec<u8> {
        directory_chain_fixture_with_gap(dir_sectors, 0)
    }

    fn directory_chain_fixture_with_gap(dir_sectors: usize, gap_sectors: usize) -> Vec<u8> {
        const SECTOR: usize = 512;
        const FAT_ENTRIES: usize = SECTOR / 4;
        const DIFAT_LINKS: usize = FAT_ENTRIES - 1;
        let mut fat_sectors = 1usize;
        let mut difat_sectors = 0usize;
        loop {
            let total = fat_sectors + difat_sectors + gap_sectors + dir_sectors;
            let needed_fat = total.div_ceil(FAT_ENTRIES);
            let needed_difat = needed_fat
                .saturating_sub(HEADER_DIFAT_ENTRIES)
                .div_ceil(DIFAT_LINKS);
            if (fat_sectors, difat_sectors) == (needed_fat, needed_difat) {
                break;
            }
            fat_sectors = needed_fat;
            difat_sectors = needed_difat;
        }
        let total = fat_sectors + difat_sectors + gap_sectors + dir_sectors;
        let first_directory = fat_sectors + difat_sectors + gap_sectors;
        let mut out = vec![0u8; SECTOR * (total + 1)];
        {
            let header = &mut out[..SECTOR];
            header[..8].copy_from_slice(&CFB_MAGIC);
            header[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
            header[26..28].copy_from_slice(&3u16.to_le_bytes());
            header[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
            header[30..32].copy_from_slice(&9u16.to_le_bytes());
            header[32..34].copy_from_slice(&6u16.to_le_bytes());
            header[44..48].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
            header[48..52].copy_from_slice(&(first_directory as u32).to_le_bytes());
            header[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
            header[60..64].copy_from_slice(&CFB_END_OF_CHAIN.to_le_bytes());
            header[68..72].copy_from_slice(
                &(if difat_sectors == 0 {
                    CFB_END_OF_CHAIN
                } else {
                    fat_sectors as u32
                })
                .to_le_bytes(),
            );
            header[72..76].copy_from_slice(&(difat_sectors as u32).to_le_bytes());
            for slot in 0..HEADER_DIFAT_ENTRIES {
                let value = if slot < fat_sectors.min(HEADER_DIFAT_ENTRIES) {
                    slot as u32
                } else {
                    CFB_FREE_SECTOR
                };
                let at = HEADER_DIFAT + 4 * slot;
                header[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        let mut fat: Vec<u32> = vec![CFB_FREE_SECTOR; fat_sectors * FAT_ENTRIES];
        for entry in fat.iter_mut().take(fat_sectors) {
            *entry = 0xFFFF_FFFD;
        }
        for entry in fat.iter_mut().skip(fat_sectors).take(difat_sectors) {
            *entry = 0xFFFF_FFFC;
        }
        for index in 0..dir_sectors {
            let sector = first_directory + index;
            fat[sector] = if index + 1 == dir_sectors {
                CFB_END_OF_CHAIN
            } else {
                (sector + 1) as u32
            };
        }
        for (index, entry) in fat.iter().enumerate() {
            let at = SECTOR + index * 4;
            out[at..at + 4].copy_from_slice(&entry.to_le_bytes());
        }
        for difat_index in 0..difat_sectors {
            let sector = fat_sectors + difat_index;
            let at = SECTOR * (sector + 1);
            for link in 0..DIFAT_LINKS {
                let fat_index = HEADER_DIFAT_ENTRIES + difat_index * DIFAT_LINKS + link;
                let value = if fat_index < fat_sectors {
                    fat_index as u32
                } else {
                    CFB_FREE_SECTOR
                };
                out[at + link * 4..at + link * 4 + 4].copy_from_slice(&value.to_le_bytes());
            }
            let next = if difat_index + 1 == difat_sectors {
                CFB_END_OF_CHAIN
            } else {
                sector as u32 + 1
            };
            out[at + DIFAT_LINKS * 4..at + SECTOR].copy_from_slice(&next.to_le_bytes());
        }
        out
    }

    /// A reader that counts the bytes it has been asked for, so a test can
    /// prove the guard stops before the directory data.
    struct CountingReader<R> {
        inner: R,
        bytes_read: usize,
    }

    impl<R> CountingReader<R> {
        fn new(inner: R) -> Self {
            Self {
                inner,
                bytes_read: 0,
            }
        }
    }

    impl<R: Read> Read for CountingReader<R> {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            let read = self.inner.read(buf)?;
            self.bytes_read += read;
            Ok(read)
        }
    }

    impl<R: Seek> Seek for CountingReader<R> {
        fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
            self.inner.seek(pos)
        }
    }

    /// Patch a stream's directory-entry size field (the 8 bytes at +120)
    /// by finding its UTF-16 name in the built container.
    fn patch_stream_declared_size(bytes: &mut [u8], name: &str, size: u64) -> bool {
        let encoded: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let Some(at) = find_subslice(bytes, &encoded) else {
            return false;
        };
        // Directory entries are 128 bytes and aligned to their directory
        // sector; the name begins at entry offset 0.
        let entry = at - at % 128;
        let size_at = entry + 120;
        if size_at + 8 > bytes.len() {
            return false;
        }
        bytes[size_at..size_at + 8].copy_from_slice(&size.to_le_bytes());
        true
    }

    /// The first sector and declared size of a named stream, from its
    /// 128-byte directory entry.
    fn stream_location(bytes: &[u8], name: &str) -> Option<(u32, u64)> {
        let encoded: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let at = find_subslice(bytes, &encoded)?;
        let entry = at - at % 128;
        let start = le32(bytes.get(entry..entry + 128)?, 116)?;
        let size = u64::from_le_bytes(bytes.get(entry + 120..entry + 128)?.try_into().ok()?);
        Some((start, size))
    }

    /// Rewrite one regular-FAT entry (the fixture's single FAT sector is
    /// the header's first DIFAT entry).
    fn patch_fat_entry(bytes: &mut [u8], sector: u32, value: u32) -> bool {
        let Some(fat_sector_id) = le32(bytes, HEADER_DIFAT) else {
            return false;
        };
        let at = 512 * (fat_sector_id as usize + 1) + (sector as usize % 128) * 4;
        if at + 4 > bytes.len() {
            return false;
        }
        bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        true
    }
}
