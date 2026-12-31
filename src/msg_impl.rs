//! The Outlook `.msg` engine (MS-OXMSG): an OLE2/[MS-CFB] compound-file
//! container holding a MAPI property table, a body (HTML, compressed RTF,
//! or plain text), and the recipients and attachments of the structure
//! surface. Pure Rust, no pyo3: `documents_impl` routes `Kind::Msg` here
//! and the binding layer releases the GIL around the whole pass.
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
//! either fits the ceiling or fails closed. `cfb`'s `Allocator::validate`
//! and `MiniAllocator::validate` reject duplicate-pointee FAT and MiniFAT
//! sector aliases on open, while chain walking (`Chain::new`) and open-time
//! duplicate DIFAT/directory-sector checks reject cycles. The guard decides the
//! entry count from the FAT before that allocation and rejects an
//! under-declared DIFAT chain before cfb can amplify its repeated FAT reads.
//!
//! `MessageReader` builds one bounded directory index in a single walk over
//! that validated directory and resolves every root sub-storage, property
//! presence/length, and stream read against it. Stream bytes are read
//! sequentially from the same in-memory container along the validated
//! FAT/MiniFAT chains, so `cfb`'s sibling-tree lookups are never repeated per
//! recipient, attachment, or property.
//!
//! Attachments are metadata-only in V1: the structure lane reads an
//! attachment's property table and its payload stream's *declared* length,
//! never the payload bytes — a `37010102` payload is never opened (the
//! regression tests prove it with an unreadable payload chain), and the
//! conversion lane does not touch an attachment sub-storage at all.
//!
//! # Two lanes, one reader
//!
//! The conversion lane (`parse`) fails closed: a body or header field it
//! cannot read is a refusal, because a rendered document that silently
//! dropped its text is worse than no document. The structure lane
//! (`structure`) reports each independent metadata loss in the payload's
//! `unreadable_parts` and carries on, since every field stands on its own.
//! Both share one reader and one set of bounds; only the loss policy
//! differs, so a fix to the container handling lands on both.
//!
//! # Properties and bodies
//!
//! The root `__properties_version1.0` stream is a 32-byte header followed
//! by 16-byte entries ([MS-OXMSG] 2.4.1.1/2.4.2); a recipient or
//! attachment sub-storage repeats the stream with an 8-byte header.
//! Fixed-length values are inline; variable-length values live in
//! `__substg1.0_<PPPP><TTTT>` streams, the property id then its type
//! ([MS-OXMSG] 2.1.3).
//! Strings decode as UTF-16LE (`PtypString`) or through the message/
//! internet codepage (`PtypString8`), with Windows-1252 as the unknown-
//! codepage fallback. `PtypTime` is a FILETIME, converted with a checked
//! 1601→1970 tick subtraction into `jiff::Timestamp` and rendered as
//! RFC 3339 UTC.
//!
//! Body priority is `PR_HTML`, then `PR_RTF_COMPRESSED`, then
//! `PR_BODY`. `PR_HTML` is read under any of its three MS-OXMSG spellings:
//! `PtypBinary` first, then the `PtypString` (UTF-16LE) value, then the
//! `PtypString8` (codepage) value; the first present spelling owns the
//! property, so a broken one is reported rather than skipped in favour of a
//! lower spelling. The RTF lane is the bounded MS-OXRTFCP decompressor
//! ([`decompress_rtf`]): the 207-byte initial dictionary in a 4096-byte ring
//! buffer, big-endian dictionary references, an incremental `try_reserve`
//! growth cap, and
//! the format's raw reflected CRC-32 (initial state zero, no final XOR).
//! Decompressed RTF is handed to the markdown lane's anydoc RTF reader,
//! which keeps prose, lists, tables, and hyperlink fields; V1 deliberately
//! does not de-encapsulate MS-OXRTFEX `\fromhtml1` HTML. The algorithm is
//! in-crate rather than the published `compressed-rtf` crate so this module
//! owns its incremental decompression cap directly and keeps the dependency
//! graph minimal (`docs/dependencies.md`); the protocol's two published
//! examples and wrap-boundary tests pin the implementation.

use std::collections::HashMap;
use std::io::{Cursor, Read, Seek, SeekFrom};

use crate::bounded_io::read_bounded_into;

mod cfb_directory;
use cfb_directory::{DirectoryIndex, NodeId, ROOT};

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
const HEADER_FIRST_MINIFAT_SECTOR: usize = 60;
const HEADER_FIRST_DIFAT_SECTOR: usize = 68;
const HEADER_DIFAT: usize = 76;
const HEADER_DIFAT_ENTRIES: usize = 109;

const CFB_FREE_SECTOR: u32 = 0xFFFF_FFFF;
const CFB_END_OF_CHAIN: u32 = 0xFFFF_FFFE;
const CFB_FAT_SECTOR: u32 = 0xFFFF_FFFD;
const CFB_DIFAT_SECTOR: u32 = 0xFFFF_FFFC;
const CFB_MAX_REGULAR_SECTOR: u32 = 0xFFFF_FFFA;

/// MS-OXMSG property ids the conversion and structure surfaces read. The
/// `PidTag*` names are the protocol's own, so a reader can look a value up
/// in [MS-OXPROPS] without a second table.
const PID_TAG_MESSAGE_CLASS: u16 = 0x001A;
const PID_TAG_SUBJECT: u16 = 0x0037;
const PID_TAG_CLIENT_SUBMIT_TIME: u16 = 0x0039;
const PID_TAG_SENT_REPRESENTING_NAME: u16 = 0x0042;
const PID_TAG_SENT_REPRESENTING_ADDRESS_TYPE: u16 = 0x0064;
const PID_TAG_SENT_REPRESENTING_EMAIL_ADDRESS: u16 = 0x0065;
const PID_TAG_BODY: u16 = 0x1000;
const PID_TAG_RTF_COMPRESSED: u16 = 0x1009;
const PID_TAG_HTML: u16 = 0x1013;
const PID_TAG_INTERNET_MESSAGE_ID: u16 = 0x1035;
const PID_TAG_IN_REPLY_TO_ID: u16 = 0x1042;
const PID_TAG_RECIPIENT_TYPE: u16 = 0x0C15;
const PID_TAG_SENDER_NAME: u16 = 0x0C1A;
const PID_TAG_SENDER_ADDRESS_TYPE: u16 = 0x0C1E;
const PID_TAG_SENDER_EMAIL_ADDRESS: u16 = 0x0C1F;
const PID_TAG_DISPLAY_CC: u16 = 0x0E03;
const PID_TAG_DISPLAY_TO: u16 = 0x0E04;
const PID_TAG_MESSAGE_DELIVERY_TIME: u16 = 0x0E06;
const PID_TAG_DISPLAY_NAME: u16 = 0x3001;
const PID_TAG_ADDRESS_TYPE: u16 = 0x3002;
const PID_TAG_EMAIL_ADDRESS: u16 = 0x3003;
const PID_TAG_ATTACH_DATA_BINARY: u16 = 0x3701;
const PID_TAG_ATTACH_SHORT_FILENAME: u16 = 0x3704;
const PID_TAG_ATTACHMENT_METHOD: u16 = 0x3705;
const PID_TAG_ATTACH_LONG_FILENAME: u16 = 0x3707;
const PID_TAG_ATTACH_MIME_TAG: u16 = 0x370E;
const PID_TAG_ATTACH_CONTENT_ID: u16 = 0x3712;
const PID_TAG_SMTP_ADDRESS: u16 = 0x39FE;
const PID_TAG_MESSAGE_CODEPAGE: u16 = 0x3FFD;
const PID_TAG_INTERNET_CODEPAGE: u16 = 0x3FDE;
const PID_TAG_SENDER_SMTP_ADDRESS: u16 = 0x5D01;
const PID_TAG_SENT_REPRESENTING_SMTP_ADDRESS: u16 = 0x5D02;

/// The sender's display-name spellings, in precedence order.
const SENDER_NAMES: &[u16] = &[PID_TAG_SENT_REPRESENTING_NAME, PID_TAG_SENDER_NAME];

/// The sender's SMTP spellings, in precedence order: an SMTP address is
/// the address the sender actually used, so it wins over an X.500 DN.
const SENDER_SMTP_ADDRESSES: &[u16] = &[
    PID_TAG_SENT_REPRESENTING_SMTP_ADDRESS,
    PID_TAG_SENDER_SMTP_ADDRESS,
];

/// The sender's non-SMTP address spellings, each with the address-type
/// property that names the directory it belongs to (`EX` for an X.500 DN).
const SENDER_EMAIL_ADDRESSES: &[(u16, u16)] = &[
    (
        PID_TAG_SENT_REPRESENTING_EMAIL_ADDRESS,
        PID_TAG_SENT_REPRESENTING_ADDRESS_TYPE,
    ),
    (PID_TAG_SENDER_EMAIL_ADDRESS, PID_TAG_SENDER_ADDRESS_TYPE),
];

/// The top-level property-table stream name ([MS-OXMSG] 2.4.1.1): required
/// in the root storage and repeated inside every recipient and attachment
/// sub-storage.
const PROPERTY_STREAM_NAME: &str = "__properties_version1.0";

/// The sub-storage name prefixes and the fixed width of their hexadecimal
/// object numbers ([MS-OXMSG] 2.2.1/2.2.2).
const RECIPIENT_STORAGE_PREFIX: &str = "__recip_version1.0_#";
const ATTACHMENT_STORAGE_PREFIX: &str = "__attach_version1.0_#";
const OBJECT_NUMBER_DIGITS: usize = 8;

/// The root property stream's fixed header ([MS-OXMSG] 2.4.2) and the
/// shorter one every recipient/attachment property stream carries.
const ROOT_PROPERTY_HEADER_LEN: usize = 32;
const OBJECT_PROPERTY_HEADER_LEN: usize = 8;

/// The codepage an unassigned `PidTagMessageCodepage` falls back to: the
/// protocol's default single-byte codepage.
const DEFAULT_CODEPAGE: u32 = 1252;

/// [MS-OXCDATA] `PidTagRecipientType` values: the To/Cc/Bcc partition.
const RECIPIENT_TYPE_TO: u32 = 1;
const RECIPIENT_TYPE_CC: u32 = 2;
const RECIPIENT_TYPE_BCC: u32 = 3;

/// The structure lane's `unreadable_parts` cap: enough to describe several
/// independent losses, small enough that a metadata bomb cannot inflate
/// the report.
pub const MAX_UNREADABLE_PARTS: usize = 32;

/// Declared recipient/attachment counts are bounded even on the conversion
/// lane, which does not walk either collection. The structure lane reuses
/// these limits when it materializes the metadata, so a [`MsgStructure`]
/// never carries more recipients or attachments than this; public so a
/// consumer can pin the bound the payload guarantees.
pub const MAX_RECIPIENT_COUNT: u32 = 2_048;
pub const MAX_ATTACHMENT_COUNT: u32 = 2_048;

/// [MS-OXCDATA] property types this engine reads.
const PT_I2: u16 = 0x0002;
const PT_I4: u16 = 0x0003;
const PT_STRING8: u16 = 0x001E;
const PT_STRING: u16 = 0x001F;
const PT_TIME: u16 = 0x0040;
const PT_BINARY: u16 = 0x0102;

/// The `PR_HTML` spellings in precedence order: the binary value Outlook
/// writes most often, then the Unicode string, then the codepage string.
const HTML_SPELLINGS: &[u16] = &[PT_BINARY, PT_STRING, PT_STRING8];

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

/// Outcome of [`open_guarded_seekable`]: separates an environmental reader
/// failure (including a file that shrank below the length it was opened with)
/// from malformed or over-cap CFB bytes.
#[derive(Debug)]
pub(crate) enum OpenGuardedError {
    Io(std::io::Error),
    Malformed(MsgError),
}

/// Reader wrapper used by [`open_guarded_seekable`] to tell an underlying I/O
/// failure or premature EOF (file shrank below its opened length) apart from
/// `cfb` seeking past EOF due to malformed container headers.
pub(crate) struct TrackedSeekReader<R> {
    inner: R,
    expected_len: u64,
    pos: u64,
    reader_err: std::rc::Rc<std::cell::Cell<bool>>,
    short_read: std::rc::Rc<std::cell::Cell<bool>>,
}

impl<R> TrackedSeekReader<R> {
    fn new(
        inner: R,
        expected_len: u64,
        reader_err: std::rc::Rc<std::cell::Cell<bool>>,
        short_read: std::rc::Rc<std::cell::Cell<bool>>,
    ) -> Self {
        Self {
            inner,
            expected_len,
            pos: 0,
            reader_err,
            short_read,
        }
    }
}

impl<R: Read> Read for TrackedSeekReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        match self.inner.read(buf) {
            Ok(0) => {
                if self.pos < self.expected_len {
                    self.short_read.set(true);
                }
                Ok(0)
            }
            Ok(n) => {
                self.pos = self.pos.saturating_add(n as u64);
                Ok(n)
            }
            Err(err) => {
                if err.kind() != std::io::ErrorKind::Interrupted {
                    self.reader_err.set(true);
                }
                Err(err)
            }
        }
    }
}

impl<R: Seek> Seek for TrackedSeekReader<R> {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        match self.inner.seek(pos) {
            Ok(new_pos) => {
                self.pos = new_pos;
                Ok(new_pos)
            }
            Err(err) => {
                self.reader_err.set(true);
                Err(err)
            }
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

/// The decoded body of a message. `Html` carries decoded UTF-8 HTML from
/// whichever `PR_HTML` spelling the message carries: the `PtypString` value
/// is UTF-16LE, while the `PtypBinary` and `PtypString8` values decode
/// through explicit `PidTagInternetCodepage`, else explicit
/// `PidTagMessageCodepage`, else the HTML lane's BOM/`<meta>`/UTF-8/
/// `chardetng` decoder. `Rtf` carries decompressed RTF for anydoc's RTF
/// reader; `Plain` is the decoded `PR_BODY` text.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Body {
    Html(String),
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

/// One message's structured metadata ([MS-OXMSG] properties, recipients,
/// attachments), the structure surface's payload. Every body part is
/// reported raw: the conversion lane's HTML/RTF engines never run here, so
/// `body_html` is the decoded `PR_HTML` and `body_text` the decoded
/// `PR_BODY`, each independently present or absent.
///
/// Synced mirrors (keep fields in lockstep on any additive change):
/// `tors-documents/src/shared_views.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MsgStructure {
    /// The sender, when the message names one.
    pub sender: Option<MsgPerson>,
    /// Recipients by `PidTagRecipientType`: 1 is To, 2 Cc, 3 Bcc. A
    /// recipient whose type is missing or unknown is reported in
    /// [`MsgStructure::unreadable_parts`] instead of guessed into a list.
    pub to: Vec<MsgPerson>,
    pub cc: Vec<MsgPerson>,
    pub bcc: Vec<MsgPerson>,
    pub subject: Option<String>,
    /// `PidTagMessageClass` ("IPM.Note", …).
    pub message_class: Option<String>,
    /// `PidTagClientSubmitTime` — when the sender submitted the message.
    /// Never conflated with [`MsgStructure::received_at`].
    pub sent_at: Option<String>,
    /// `PidTagMessageDeliveryTime` — when the transport delivered it.
    pub received_at: Option<String>,
    /// `PidTagInternetMessageId`.
    pub message_id: Option<String>,
    /// `PidTagInReplyToId`.
    pub in_reply_to: Option<String>,
    /// Which body part the property table selects: `"html"`, `"rtf"`,
    /// `"plain"`, or `"none"` when no body part is selected.
    pub body_format: &'static str,
    /// The raw `PR_BODY` text, decoded through the message codepage.
    pub body_text: Option<String>,
    /// The raw decoded `PR_HTML`, `None` when the message carries none
    /// (V1 does not de-encapsulate MS-OXRTFEX `\fromhtml1`, so an
    /// HTML-in-RTF message honestly reports `body_format == "rtf"` here).
    /// Any of `PR_HTML`'s spellings (`PtypBinary`, `PtypString`, or
    /// `PtypString8`) is decoded here, the first present spelling owning the
    /// property. This is untrusted raw email HTML: sanitize it before
    /// rendering in a browser or webview.
    pub body_html: Option<String>,
    /// Whether an RTF body property is present.
    pub has_rtf: bool,
    /// Metadata-only attachments, in the message's own attachment order.
    pub attachments: Vec<MsgAttachment>,
    /// Independent metadata losses the parse worked around, each a fixed
    /// phrase plus numeric identifiers (never container-chosen text): an
    /// unassigned codepage, an out-of-range FILETIME, a missing value or
    /// payload stream, a recipient without a usable type, a non-storage
    /// root entry carrying a collection prefix, or a declared collection
    /// count above the storages found. Capped at [`MAX_UNREADABLE_PARTS`].
    pub unreadable_parts: Vec<String>,
    /// True when a list cap stopped the build — the 2,048-recipient and
    /// 2,048-attachment caps (declared or actual) or an entry past
    /// [`MAX_UNREADABLE_PARTS`]. Never set for a resource-safety refusal:
    /// those fail the call.
    pub entries_truncated: bool,
}

/// One address: a display name and/or an address with the directory its
/// type names.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MsgPerson {
    /// The display name (`PidTagDisplayName` on a recipient,
    /// `PidTagSenderName`/`PidTagSentRepresentingName` on the sender).
    pub name: Option<String>,
    /// The address. An SMTP spelling wins over an X.500 DN.
    pub address: Option<String>,
    /// `"SMTP"` when the address came from an SMTP property; otherwise the
    /// message's own `PidTagAddressType` (`"EX"` for an X.500 DN).
    pub address_type: Option<String>,
}

/// One attachment's metadata. The payload bytes never cross this surface:
/// `size_bytes` is the container's declared stream length and the payload
/// stream is never opened.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
#[non_exhaustive]
pub struct MsgAttachment {
    /// The message's own attachment number, from the
    /// `__attach_version1.0_#<hex>` storage name.
    pub index: u32,
    /// The filename: long (`PidTagAttachLongFilename`) over short
    /// (`PidTagAttachShortFilename`) over display name, NUL-stripped and
    /// untrusted.
    pub filename: Option<String>,
    /// `PidTagAttachMimeTag`.
    pub mime_type: Option<String>,
    /// `PidTagAttachContentId`, the inline-part identifier.
    pub content_id: Option<String>,
    /// The declared size of the by-value payload stream, never read.
    pub size_bytes: Option<u64>,
    /// `"by_value" | "embedded_msg" | "reference" | "ole" | "other"`,
    /// from `PidTagAttachMethod`. A missing method reports `"other"`.
    pub method: &'static str,
    /// Whether the attachment is an inline part (`content_id.is_some()`).
    pub is_inline: bool,
}

/// The structure lane's bounded record of independent metadata losses.
/// Every part is a fixed phrase plus numeric identifiers, so no
/// container-chosen text (a display name, a stream name) can reach the
/// report; past [`MAX_UNREADABLE_PARTS`] the list stops and the
/// truncation flag is set.
#[derive(Debug, Default)]
struct Losses {
    parts: Vec<String>,
    capped: bool,
    recorded: usize,
}

impl Losses {
    fn record(&mut self, part: String) {
        self.recorded += 1;
        if self.parts.len() < MAX_UNREADABLE_PARTS {
            self.parts.push(part);
        } else {
            self.capped = true;
        }
    }
}

/// The canonical [MS-OXCDATA] 2.9 property tag: the property type in the low
/// 16 bits (wire bytes 0..2) and the property id in the high 16 bits (wire
/// bytes 2..4).
const fn property_tag(id: u16, typ: u16) -> u32 {
    ((id as u32) << 16) | typ as u32
}

/// The `__substg1.0_<PPPP><TTTT>` value-stream name of a property
/// ([MS-OXMSG] 2.1.3): the property id, then its type, which is
/// [`property_tag`] rendered as eight uppercase hex digits.
fn substg_stream_name(id: u16, typ: u16) -> String {
    format!("__substg1.0_{:08X}", property_tag(id, typ))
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
/// chain, returning both the FAT sector ids and the DIFAT chain sector ids.
/// The declared count is bounded by the file's actual sector count, and every
/// DIFAT sector is range- and cycle-checked before it is read.
fn read_fat_sector_ids<R: Read + Seek>(
    reader: &mut R,
    header: &[u8],
    total_sectors: u64,
    sector_size: usize,
    entries_per_fat_sector: usize,
) -> Result<(Vec<u32>, Vec<u32>), MsgError> {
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
        if id > CFB_MAX_REGULAR_SECTOR || u64::from(id) >= total_sectors {
            return Err(malformed(
                "the header's DIFAT names a FAT sector past the end of the file",
            ));
        }
        ids.push(id);
    }

    let mut current = le32(header, HEADER_FIRST_DIFAT_SECTOR).ok_or(MsgError::NotMsg)?;
    let mut seen = std::collections::HashSet::new();
    let mut difat_sector_ids = Vec::new();
    while ids.len() < num_fat_sectors {
        if current > CFB_MAX_REGULAR_SECTOR || u64::from(current) >= total_sectors {
            return Err(malformed(
                "the DIFAT chain ends before all declared FAT sectors are named",
            ));
        }
        if !seen.insert(current) {
            return Err(malformed("the DIFAT chain contains a cycle"));
        }
        difat_sector_ids.push(current);
        let offset = sector_offset(current, sector_size)
            .ok_or_else(|| malformed("the DIFAT sector id overflows the file offset"))?;
        let sector = read_at(reader, offset, sector_size).map_err(MsgError::Container)?;
        for slot in 0..entries_per_fat_sector - 1 {
            if ids.len() == num_fat_sectors {
                break;
            }
            let id = le32(&sector, slot * 4).ok_or_else(|| malformed("truncated DIFAT entry"))?;
            if id == CFB_FREE_SECTOR
                || id > CFB_MAX_REGULAR_SECTOR
                || u64::from(id) >= total_sectors
            {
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
    Ok((ids, difat_sector_ids))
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
/// `cfb`'s `Allocator::validate` and `MiniAllocator::validate` reject
/// duplicate-pointee FAT and MiniFAT sector aliases on open, while chain
/// walking (`Chain::new`) and open-time duplicate DIFAT/directory-sector
/// checks reject cycles. The guard also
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
    // holds `floor(L / sector_size) - 1` complete sectors. Intentionally
    // stricter than `cfb::Sectors::new` (`div_ceil`) so a truncated trailing
    // sector fails closed instead of being treated as addressable.
    let total_sectors = (file_len / sector_size as u64).saturating_sub(1);
    if total_sectors == 0 {
        return Err(MsgError::NotMsg);
    }

    let (fat_sector_ids, _) = read_fat_sector_ids(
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

/// Format an OLE pre-open directory guard error in lane-neutral wording for
/// non-`.msg` callers (such as `Engine::Anydoc`), where `MsgError::NotMsg`
/// indicates an invalid or truncated CFB header or sector layout rather than
/// a missing MAPI property table.
pub(crate) fn format_ole_guard_error(err: &MsgError) -> String {
    match err {
        MsgError::NotMsg => {
            "OLE pre-open guard: invalid or truncated OLE/CFB header or sector layout".to_string()
        }
        MsgError::Container(_)
        | MsgError::DirectoryTooLarge { .. }
        | MsgError::StreamTooLarge { .. }
        | MsgError::ReadBudgetExceeded { .. }
        | MsgError::CorruptProperties(_)
        | MsgError::Corrupt(_)
        | MsgError::Rtf(_) => format!("OLE pre-open guard: {err}"),
    }
}

/// Open a CFB container behind the directory guard, with a small stream
/// buffer. Every `.msg` open (sniffing, conversion, and later structure
/// extraction) goes through here. The documents lane's fail-closed macro
/// inspection uses it too: it needs the same guarded container over a
/// seekable reader rather than a byte slice.
pub(crate) fn open_guarded<R: Read + Seek>(
    mut reader: R,
) -> Result<cfb::CompoundFile<R>, MsgError> {
    check_directory_entries(&mut reader)?;
    reader
        .seek(SeekFrom::Start(0))
        .map_err(MsgError::Container)?;
    cfb::OpenOptions::new()
        .max_buffer_size(STREAM_BUFFER_MAX)
        .open_with(reader)
        .map_err(MsgError::Container)
}

/// Seekable sibling of [`open_guarded`] anchored to the length `expected_len`
/// the caller opened the file with. Separates genuine reader I/O failures (and
/// files that shrank below `expected_len`) from malformed container bytes
/// without guessing from `ErrorKind`.
pub(crate) fn open_guarded_seekable<R: Read + Seek>(
    reader: R,
    expected_len: u64,
) -> Result<cfb::CompoundFile<TrackedSeekReader<R>>, OpenGuardedError> {
    let reader_err = std::rc::Rc::new(std::cell::Cell::new(false));
    let short_read = std::rc::Rc::new(std::cell::Cell::new(false));
    let mut tracked = TrackedSeekReader::new(
        reader,
        expected_len,
        std::rc::Rc::clone(&reader_err),
        std::rc::Rc::clone(&short_read),
    );
    let actual_len = tracked
        .seek(SeekFrom::End(0))
        .map_err(OpenGuardedError::Io)?;
    if actual_len < expected_len {
        return Err(OpenGuardedError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "the container is shorter than the length it was opened with",
        )));
    }
    if let Err(err) = check_directory_entries(&mut tracked) {
        return Err(classify_cfb_error(err, &reader_err, &short_read));
    }
    tracked
        .seek(SeekFrom::Start(0))
        .map_err(OpenGuardedError::Io)?;
    cfb::OpenOptions::new()
        .max_buffer_size(STREAM_BUFFER_MAX)
        .open_with(tracked)
        .map_err(|err| classify_cfb_error(MsgError::Container(err), &reader_err, &short_read))
}

fn classify_cfb_error(
    err: MsgError,
    reader_err: &std::cell::Cell<bool>,
    short_read: &std::cell::Cell<bool>,
) -> OpenGuardedError {
    if reader_err.get() || short_read.get() {
        let io = match err {
            MsgError::Container(io) => io,
            _ => std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "the container is shorter than the length it was opened with",
            ),
        };
        OpenGuardedError::Io(io)
    } else {
        OpenGuardedError::Malformed(err)
    }
}

/// Whether these bytes are an Outlook `.msg` container: a well-formed
/// [MS-CFB] file whose root carries a `__properties_version1.0` stream of
/// at least the 32-byte header. This is the corroborating check that keeps
/// `.doc`/`.xls`/`.ppt`/`EncryptedPackage` OLE containers out of the
/// `Kind::Msg` row; the stream name and its minimum length are the
/// [MS-OXMSG] 2.4.1.1 top-level property-table requirement.
pub(crate) fn is_msg_ole(bytes: &[u8]) -> bool {
    match open_guarded(Cursor::new(bytes)) {
        Ok(container) => is_msg_container(&container),
        Err(_) => false,
    }
}

/// [`is_msg_ole`]'s twin for a container the caller has already opened through
/// [`open_guarded`]: the same property-table check without a second container
/// parse.
pub(crate) fn is_msg_container<R: Read + Seek>(container: &cfb::CompoundFile<R>) -> bool {
    // The sniff reads the directory entry, not the stream: a message whose
    // property chain is corrupt is still a message, and claiming one should
    // cost the container parse rather than a property-table read.
    let Ok(entry) = container.entry(PROPERTY_STREAM_NAME) else {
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
    /// Parse the root property stream: the 32-byte header ([MS-OXMSG]
    /// 2.4.2) carrying the declared recipient/attachment counts, plus the
    /// 16-byte entries.
    fn parse_root(bytes: &[u8]) -> Result<Self, MsgError> {
        let entries = parse_entries(bytes, ROOT_PROPERTY_HEADER_LEN)?;
        // The entry parser refused a stream shorter than the header, so
        // both count windows exist.
        Ok(Self {
            entries,
            declared_recipients: le32(bytes, 16).unwrap_or(0),
            declared_attachments: le32(bytes, 20).unwrap_or(0),
        })
    }

    /// Parse a recipient/attachment property stream: the 8-byte object
    /// header plus the 16-byte entries. Only the root table declares the
    /// collection counts.
    fn parse_object(bytes: &[u8]) -> Result<Self, MsgError> {
        Ok(Self {
            entries: parse_entries(bytes, OBJECT_PROPERTY_HEADER_LEN)?,
            declared_recipients: 0,
            declared_attachments: 0,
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
}

/// Parse the 16-byte entries that follow a `header_len`-byte property
/// stream header. A zero tag is unallocated padding and is skipped;
/// duplicate tags keep the first entry, the spec's one-entry-per-property
/// shape.
fn parse_entries(bytes: &[u8], header_len: usize) -> Result<HashMap<u32, PropertyEntry>, MsgError> {
    let body = bytes.get(header_len..).ok_or_else(|| {
        MsgError::CorruptProperties(format!(
            "the property stream is {} bytes, shorter than its {header_len}-byte header",
            bytes.len()
        ))
    })?;
    let (chunks, remainder) = body.as_chunks::<16>();
    if !remainder.is_empty() {
        return Err(MsgError::CorruptProperties(format!(
            "the property stream has a {}-byte trailing partial entry",
            remainder.len()
        )));
    }
    let mut entries = HashMap::with_capacity(chunks.len());
    for entry in chunks {
        // `as_chunks` hands over a fixed 16-byte array: these reads are
        // in-bounds by the type, not by a runtime check.
        let tag = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        if tag == 0 {
            continue;
        }
        let flags = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        let mut value = [0u8; 8];
        value.copy_from_slice(&entry[8..16]);
        entries.entry(tag).or_insert(PropertyEntry { flags, value });
    }
    Ok(entries)
}

/// A bounded stream reader over one opened container. Every read is
/// checked against the stream's own ceiling, the declared length, and the
/// shared cumulative budget before any bytes are buffered.
///
/// The reader also owns the lane's loss policy: a reader opened with
/// [`MessageReader::open_reporting_losses`] records each per-property
/// defect and carries on (the structure surface), while one opened with
/// [`MessageReader::open`] refuses it (the conversion surface, where a
/// selected body or header field that cannot be read is worse than no
/// document at all). Resource-safety refusals fail both lanes.
struct MessageReader<'a> {
    index: DirectoryIndex<'a>,
    budget: ReadBudget,
    losses: Option<Losses>,
}

impl<'a> MessageReader<'a> {
    fn new(bytes: &'a [u8], losses: Option<Losses>) -> Result<Self, MsgError> {
        // Validate the container through cfb's guarded open first; the index
        // then walks the already-validated directory once.
        open_guarded(Cursor::new(bytes))?;
        Ok(Self {
            index: DirectoryIndex::build(bytes)?,
            budget: ReadBudget::for_input(bytes.len()),
            losses,
        })
    }

    /// The conversion lane's reader: a per-property defect is an error.
    fn open(bytes: &'a [u8]) -> Result<Self, MsgError> {
        Self::new(bytes, None)
    }

    /// The structure lane's reader: a per-property defect is recorded in
    /// the payload's `unreadable_parts` instead of failing the call.
    fn open_reporting_losses(bytes: &'a [u8]) -> Result<Self, MsgError> {
        Self::new(bytes, Some(Losses::default()))
    }

    /// The accumulated loss record, taken from the reader at the end of a
    /// structure parse.
    fn take_losses(&mut self) -> Losses {
        self.losses.take().unwrap_or_default()
    }

    /// A per-property defect: recorded and reported as absent when this
    /// reader reports losses, refused otherwise.
    fn lost<T>(&mut self, part: String) -> Result<Option<T>, MsgError> {
        match &mut self.losses {
            Some(losses) => {
                losses.record(part);
                Ok(None)
            }
            None => Err(MsgError::Corrupt(part)),
        }
    }

    /// Read one stream by name. `None` means the stream is absent; a
    /// present but over-ceiling, over-budget, aliased, or short stream is an
    /// error, never a truncated value. `cfb`'s `Allocator::validate` and
    /// `MiniAllocator::validate` reject duplicate-pointee FAT/MiniFAT sector
    /// aliases and `Chain::new` rejects cycles, bounding chain construction by
    /// the container's sector count; `read_bounded_into` independently caps
    /// the bytes yielded here.
    ///
    /// The three checks are ordered, and the order is the contract: the
    /// stream's own ceiling is a property of the format (a 16 MiB body is a
    /// bomb whatever the budget says), the budget's exhaustion is the
    /// reader's own state (and reports the single byte it would ask for, the
    /// smallest possible read), and a declared length the remaining budget
    /// cannot cover fails before a byte is buffered rather than after the
    /// read discovers it.
    fn read_stream(&mut self, name: &str, ceiling: usize) -> Result<Option<Vec<u8>>, MsgError> {
        self.read_stream_in(None, name, ceiling)
    }

    /// Read one stream by name from `storage` (or the root storage when
    /// `storage` is `None`), resolving the directory entry through the index.
    fn read_stream_in(
        &mut self,
        storage: Option<NodeId>,
        name: &str,
        ceiling: usize,
    ) -> Result<Option<Vec<u8>>, MsgError> {
        let parent = storage.unwrap_or(ROOT);
        let Some(entry) = self.index.find_child(parent, name) else {
            return Ok(None);
        };
        let Some(mut stream) = self.index.stream_reader(entry) else {
            return Err(MsgError::Container(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("Not a stream: {:?}", self.index.stream_path(storage, name)),
            )));
        };
        let declared = stream.len();
        if declared > ceiling as u64 {
            return Err(MsgError::StreamTooLarge {
                stream: self.index.stream_path(storage, name),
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
        if declared > effective as u64 {
            return Err(MsgError::ReadBudgetExceeded {
                remaining: self.budget.remaining,
                requested: declared as usize,
            });
        }
        // The declaration now fits the budget and the container's own reader
        // bounds every read by it, so the buffer needs only `declared` bytes
        // and any disagreement between the directory entry and the chain
        // shows up as a length mismatch, refused below.
        let (bytes, _) = read_bounded_into(&mut stream, Vec::new(), declared as usize)
            .map_err(MsgError::Container)?;
        if bytes.len() as u64 != declared {
            // The directory entry and the chain disagree: a container
            // defect, not a single property's metadata loss.
            return Err(MsgError::Container(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "stream {:?} declares {declared} bytes but yielded {}",
                    self.index.stream_path(storage, name),
                    bytes.len()
                ),
            )));
        }
        self.budget.charge(bytes.len())?;
        Ok(Some(bytes))
    }

    /// Read the first present value stream among a property id's `spellings`,
    /// in precedence order. The first present tag is the sole owner: an
    /// unreadable entry or a missing value stream is a loss and no lower
    /// spelling is tried. `None` means no tag was present, or the owning tag
    /// was lost under the structure lane's degradation policy.
    fn property_value(
        &mut self,
        fields: &Fields,
        id: u16,
        spellings: &[u16],
        ceiling: usize,
    ) -> Result<Option<(u16, Vec<u8>)>, MsgError> {
        for &typ in spellings {
            let Some(entry) = fields.properties.get(property_tag(id, typ)) else {
                continue;
            };
            if !entry.readable() {
                return self.lost(format!("property {id:#06X} is marked unreadable"));
            }
            let stream_name = substg_stream_name(id, typ);
            let Some(bytes) = self.read_stream_in(fields.storage, &stream_name, ceiling)? else {
                return self.lost(format!("property {id:#06X} has no value stream"));
            };
            return Ok(Some((typ, bytes)));
        }
        Ok(None)
    }

    /// Read a `PtypString`/`PtypString8` property: Unicode first, then the
    /// codepage-encoded spelling. `None` means neither tag is present; a
    /// present tag whose value stream is missing is a loss (see
    /// [`MessageReader::lost`]). An empty value stream is `Some("")`:
    /// presence is the caller's question.
    fn string_property(
        &mut self,
        fields: &Fields,
        id: u16,
        codepage: u32,
        ceiling: usize,
    ) -> Result<Option<String>, MsgError> {
        Ok(self
            .property_value(fields, id, &[PT_STRING, PT_STRING8], ceiling)?
            .map(|(typ, bytes)| decode_string(&bytes, typ, codepage)))
    }

    /// Read a `PtypBinary` property. `None` means the tag is absent; a
    /// present tag whose value stream is missing is a loss.
    fn binary_property(
        &mut self,
        fields: &Fields,
        id: u16,
        ceiling: usize,
    ) -> Result<Option<Vec<u8>>, MsgError> {
        Ok(self
            .property_value(fields, id, &[PT_BINARY], ceiling)?
            .map(|(_, bytes)| bytes))
    }

    /// Read `PR_HTML` under its three spellings. The decoded value is the
    /// body the conversion lane renders and the structure lane reports; it is
    /// decoded exactly once here, so a downstream HTML engine receives text.
    /// An empty or NUL-only stream is `Some("")`: the message carries an HTML
    /// body that happens to be empty, and it still selects HTML over RTF and
    /// plain text.
    fn html_body(
        &mut self,
        fields: &Fields,
        html_codepage: Option<u32>,
    ) -> Result<Option<String>, MsgError> {
        Ok(self
            .property_value(fields, PID_TAG_HTML, HTML_SPELLINGS, MAX_BODY_STREAM_BYTES)?
            .map(|(typ, bytes)| match typ {
                PT_STRING => decode_utf16le(&bytes),
                PT_BINARY | PT_STRING8 => decode_html(&bytes, html_codepage),
                other => unreachable!("property_value returned non-HTML spelling {other:#06X}"),
            }))
    }

    /// The first present, non-empty text property among `ids`, in
    /// precedence order.
    fn first_text(
        &mut self,
        fields: &Fields,
        ids: &[u16],
        codepage: u32,
        ceiling: usize,
    ) -> Result<Option<String>, MsgError> {
        for &id in ids {
            if let Some(text) = self.string_property(fields, id, codepage, ceiling)?
                && !text.is_empty()
            {
                return Ok(Some(text));
            }
        }
        Ok(None)
    }

    /// The root storage's direct child storages carrying `prefix`, ordered
    /// by the object number in their name — the message's own attachment or
    /// recipient order — with a name that carries no number last. Any
    /// non-storage root entry matching `prefix` is recorded as a sanitized
    /// loss so collection entries are never silently dropped. Resolution is
    /// against the single-walk root directory index, not a per-object CFB
    /// lookup, and reads no stream bytes.
    fn collect_sub_storages(&mut self, prefix: &str, collection: &str) -> Vec<NodeId> {
        let mut storages = Vec::new();
        let mut non_storage_matches = 0usize;
        for &entry in self.index.root_children() {
            if !self.index.node_name(entry).starts_with(prefix) {
                continue;
            }
            if self.index.is_stream(entry) {
                non_storage_matches += 1;
            } else {
                storages.push(entry);
            }
        }
        if non_storage_matches > 0 {
            let noun = if non_storage_matches == 1 {
                "entry"
            } else {
                "entries"
            };
            self.note(format!(
                "{non_storage_matches} non-storage {collection} root {noun} ignored"
            ));
        }
        let order = |storage: NodeId| {
            object_number(self.index.node_name(storage), prefix).map_or((true, 0), |n| (false, n))
        };
        storages.sort_by(|&left, &right| {
            order(left)
                .cmp(&order(right))
                .then_with(|| self.index.node_name(left).cmp(self.index.node_name(right)))
        });
        storages
    }

    /// Read one sub-storage's property table. `Ok(None)` means the storage
    /// carries no readable property table; `subject` names the object in the
    /// loss record (a fixed phrase plus its number, never the container's
    /// own storage name).
    fn object_fields(
        &mut self,
        storage: NodeId,
        subject: &str,
    ) -> Result<Option<Fields>, MsgError> {
        let Some(bytes) = self.read_stream_in(
            Some(storage),
            PROPERTY_STREAM_NAME,
            MAX_PROPERTIES_STREAM_BYTES,
        )?
        else {
            return self.lost(format!("{subject} has no property table"));
        };
        // A missing table is an independent metadata loss; a present but
        // malformed table makes the container's property encoding
        // untrustworthy and fails closed like the root table.
        let properties = Properties::parse_object(&bytes)?;
        Ok(Some(Fields {
            properties,
            storage: Some(storage),
        }))
    }
}

/// One MS-OXMSG property table plus the storage its value streams live in —
/// the root storage's table, or a recipient/attachment sub-storage's — so a
/// field read never has to reconstruct the path (and cannot forget it).
struct Fields {
    properties: Properties,
    /// The indexed storage holding the value streams; `None` for the root
    /// storage.
    storage: Option<NodeId>,
}

impl Fields {
    fn root(properties: Properties) -> Self {
        Self {
            properties,
            storage: None,
        }
    }
}

/// Decode one string value: `PtypString` is UTF-16LE, `PtypString8` goes
/// through the property's codepage. Both are lossy rather than panicking;
/// trailing NULs are the stream terminator, not text.
fn decode_string(bytes: &[u8], typ: u16, codepage: u32) -> String {
    if typ == PT_STRING {
        decode_utf16le(bytes)
    } else {
        decode_codepage(bytes, codepage)
    }
}

/// Decode a UTF-16LE value: drop a trailing odd byte (half a code unit is not
/// text), then decode lossily and strip the stream's NUL terminator and any
/// leading BOM.
fn decode_utf16le(bytes: &[u8]) -> String {
    let even = bytes.len() - bytes.len() % 2;
    let (text, _, _) = encoding_rs::UTF_16LE.decode(&bytes[..even]);
    trim_nul(text.into_owned())
}

/// Decode `bytes` through `codepage`, falling back to Windows-1252 for an
/// unassigned id.
fn decode_codepage(bytes: &[u8], codepage: u32) -> String {
    let decoder = decoder_for_codepage(codepage).unwrap_or(encoding_rs::WINDOWS_1252);
    let (text, _, _) = decoder.decode(bytes);
    trim_nul(text.into_owned())
}

/// Decode `PR_HTML` bytes: when the message declares an internet or message
/// codepage, honor it; when neither is present, fall back to the HTML lane's
/// BOM / `<meta charset>` / UTF-8 / `chardetng` decoder.
fn decode_html(bytes: &[u8], codepage: Option<u32>) -> String {
    match codepage {
        Some(cp) => decode_codepage(bytes, cp),
        None => trim_nul(crate::html_encoding::html_text(bytes).into_owned()),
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

/// Map a Windows code page identifier to its [WHATWG] decoder, `None` for
/// an unassigned id. The ids are the ones [MS-OXMSG] writers use for
/// `PidTagMessageCodepage` and `PidTagInternetCodepage`.
fn decoder_for_codepage(codepage: u32) -> Option<&'static encoding_rs::Encoding> {
    use encoding_rs::*;
    Some(match codepage {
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
        // WHATWG's US-ASCII decoder is Windows-1252, preserving the
        // high bytes that frequently appear in mislabeled mail.
        20127 => WINDOWS_1252,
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
        _ => return None,
    })
}

/// Collapse a property value to one line: header fields are single-line
/// markdown, and a message's subject/display names may contain CR/LF. An
/// empty result is `None`: a header field with no visible text is absent.
fn one_line(text: String) -> Option<String> {
    let collapsed = text.split_whitespace().collect::<Vec<_>>().join(" ");
    (!collapsed.is_empty()).then_some(collapsed)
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
        .read_stream(PROPERTY_STREAM_NAME, MAX_PROPERTIES_STREAM_BYTES)?
        .ok_or(MsgError::NotMsg)?;
    let properties = Properties::parse_root(&properties_bytes)?;
    properties.enforce_conversion_entry_caps()?;

    let explicit_message_cp = reader.codepage_property(&properties, PID_TAG_MESSAGE_CODEPAGE)?;
    let message_codepage = explicit_message_cp.unwrap_or(DEFAULT_CODEPAGE);
    let html_codepage = reader
        .codepage_property(&properties, PID_TAG_INTERNET_CODEPAGE)?
        .or(explicit_message_cp);
    let fields = Fields::root(properties);

    let subject = reader
        .first_text(
            &fields,
            &[PID_TAG_SUBJECT],
            message_codepage,
            MAX_METADATA_STREAM_BYTES,
        )?
        .and_then(one_line);
    let to = reader
        .first_text(
            &fields,
            &[PID_TAG_DISPLAY_TO],
            message_codepage,
            MAX_METADATA_STREAM_BYTES,
        )?
        .and_then(one_line);
    let cc = reader
        .first_text(
            &fields,
            &[PID_TAG_DISPLAY_CC],
            message_codepage,
            MAX_METADATA_STREAM_BYTES,
        )?
        .and_then(one_line);
    let from = reader
        .sender(&fields, message_codepage)?
        .and_then(|sender| {
            person_line(
                sender.name.and_then(one_line),
                sender.address.and_then(one_line),
            )
        });
    let date = match reader.field_time(&fields.properties, PID_TAG_CLIENT_SUBMIT_TIME, "sent_at")? {
        Some(date) => Some(date),
        None => reader.field_time(
            &fields.properties,
            PID_TAG_MESSAGE_DELIVERY_TIME,
            "received_at",
        )?,
    };

    let body = if let Some(html) = reader.html_body(&fields, html_codepage)? {
        Body::Html(html)
    } else if let Some(rtf) =
        reader.binary_property(&fields, PID_TAG_RTF_COMPRESSED, MAX_BODY_STREAM_BYTES)?
    {
        Body::Rtf(decompress_rtf(&rtf)?)
    } else if let Some(text) = reader.string_property(
        &fields,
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
            from,
            to,
            cc,
            date,
        },
        body,
    })
}

/// Extract one message's structured metadata: the root properties, the
/// recipients partitioned by `PidTagRecipientType`, the attachments'
/// metadata, and every body part raw.
///
/// # Degradation versus refusal
///
/// Per-field metadata loss — an unreadable property flag, a missing value
/// stream, an unassigned codepage, an out-of-range FILETIME, a recipient
/// without a usable type, an attachment whose payload was stripped — is
/// recorded in [`MsgStructure::unreadable_parts`] and the parse carries on,
/// because each part stands on its own. Every resource-safety refusal (the
/// directory cap, a per-stream ceiling, the cumulative read budget, a
/// malformed container or property stream) fails the call: truncating past
/// one of those would hide the reason the parse could not be trusted.
///
/// Attachment payloads are never opened: `size_bytes` reads the container's
/// declared stream length, so a by-value attachment costs no payload read
/// at all.
pub(crate) fn structure(bytes: &[u8]) -> Result<MsgStructure, MsgError> {
    let mut reader = MessageReader::open_reporting_losses(bytes)?;
    let properties_bytes = reader
        .read_stream(PROPERTY_STREAM_NAME, MAX_PROPERTIES_STREAM_BYTES)?
        .ok_or(MsgError::NotMsg)?;
    let fields = Fields::root(Properties::parse_root(&properties_bytes)?);

    let explicit_message_cp =
        reader.codepage_property(&fields.properties, PID_TAG_MESSAGE_CODEPAGE)?;
    let message_codepage = explicit_message_cp.unwrap_or(DEFAULT_CODEPAGE);
    let html_codepage = reader
        .codepage_property(&fields.properties, PID_TAG_INTERNET_CODEPAGE)?
        .or(explicit_message_cp);

    let subject = reader.first_text(
        &fields,
        &[PID_TAG_SUBJECT],
        message_codepage,
        MAX_METADATA_STREAM_BYTES,
    )?;
    let message_class = reader.first_text(
        &fields,
        &[PID_TAG_MESSAGE_CLASS],
        message_codepage,
        MAX_METADATA_STREAM_BYTES,
    )?;
    let message_id = reader.first_text(
        &fields,
        &[PID_TAG_INTERNET_MESSAGE_ID],
        message_codepage,
        MAX_METADATA_STREAM_BYTES,
    )?;
    let in_reply_to = reader.first_text(
        &fields,
        &[PID_TAG_IN_REPLY_TO_ID],
        message_codepage,
        MAX_METADATA_STREAM_BYTES,
    )?;
    let sent_at = reader.field_time(&fields.properties, PID_TAG_CLIENT_SUBMIT_TIME, "sent_at")?;
    let received_at = reader.field_time(
        &fields.properties,
        PID_TAG_MESSAGE_DELIVERY_TIME,
        "received_at",
    )?;
    let sender = reader.sender(&fields, message_codepage)?;

    let body_text = reader.string_property(
        &fields,
        PID_TAG_BODY,
        message_codepage,
        MAX_BODY_STREAM_BYTES,
    )?;
    let body_html = reader.html_body(&fields, html_codepage)?;
    let has_rtf = reader.rtf_body_present(&fields)?;
    let body_format = if body_html.is_some() {
        "html"
    } else if has_rtf {
        "rtf"
    } else if body_text.is_some() {
        "plain"
    } else {
        "none"
    };

    let recipients = reader.recipients(&fields, message_codepage)?;
    let (attachments, attachments_truncated) = reader.attachments(&fields, message_codepage)?;
    let losses = reader.take_losses();

    Ok(MsgStructure {
        sender,
        to: recipients.to,
        cc: recipients.cc,
        bcc: recipients.bcc,
        subject,
        message_class,
        sent_at,
        received_at,
        message_id,
        in_reply_to,
        body_format,
        body_text,
        body_html,
        has_rtf,
        attachments,
        unreadable_parts: losses.parts,
        entries_truncated: recipients.truncated || attachments_truncated || losses.capped,
    })
}

impl MessageReader<'_> {
    /// Record a warning-level note (a codepage fallback, an unrepresentable
    /// timestamp): only a reader that keeps a loss record reports it.
    fn note(&mut self, part: String) {
        if let Some(losses) = &mut self.losses {
            losses.record(part);
        }
    }

    /// Total number of recorded losses (including any past the retention cap).
    fn loss_count(&self) -> usize {
        self.losses.as_ref().map_or(0, |losses| losses.recorded)
    }

    /// A message codepage property. Returns `None` when absent. An explicit id
    /// the decoder map does not assign decodes as Windows-1252, the protocol's
    /// default, and is noted; the conversion lane keeps its fallback silent
    /// because an unknown codepage is common in the wild and the message must
    /// still convert.
    fn codepage_property(
        &mut self,
        properties: &Properties,
        id: u16,
    ) -> Result<Option<u32>, MsgError> {
        let Some(codepage) = self.integer_property(properties, id)? else {
            return Ok(None);
        };
        if decoder_for_codepage(codepage).is_none() {
            self.note(format!(
                "codepage {codepage} is unassigned; text decoded as windows-1252"
            ));
        }
        Ok(Some(codepage))
    }

    /// An integer property read under the active lane's loss policy. An
    /// unreadable entry refuses conversion and degrades to the caller's
    /// fallback with a loss record during structure extraction.
    fn integer_property(
        &mut self,
        properties: &Properties,
        id: u16,
    ) -> Result<Option<u32>, MsgError> {
        for typ in [PT_I4, PT_I2] {
            let Some(entry) = properties.get(property_tag(id, typ)) else {
                continue;
            };
            if !entry.readable() {
                return self.lost(format!("property {id:#06X} is marked unreadable"));
            }
            let value = if typ == PT_I4 {
                entry.u32_value()
            } else {
                u32::from(u16::from_le_bytes([entry.value[0], entry.value[1]]))
            };
            return Ok(Some(value));
        }
        Ok(None)
    }

    /// A `PtypTime` field rendered as RFC 3339 UTC. An unreadable or
    /// out-of-range FILETIME follows the active lane's loss policy; zero is
    /// the protocol's "no time" and reports nothing.
    fn field_time(
        &mut self,
        properties: &Properties,
        id: u16,
        field: &str,
    ) -> Result<Option<String>, MsgError> {
        let Some(entry) = properties.get(property_tag(id, PT_TIME)) else {
            return Ok(None);
        };
        if !entry.readable() {
            return self.lost(format!("property {id:#06X} is marked unreadable"));
        }
        let ticks = entry.u64_value();
        if ticks == 0 {
            return Ok(None);
        }
        match filetime_to_rfc3339(ticks) {
            Some(text) => Ok(Some(text)),
            None => self.lost(format!("{field} is outside the representable range")),
        }
    }

    /// The sender's name and address from the message's own spellings: an
    /// SMTP address wins over an X.500 DN, and the chosen spelling's
    /// address-type property names its directory (`"SMTP"` when the SMTP
    /// property supplied it, the message's own type otherwise).
    fn sender(&mut self, fields: &Fields, codepage: u32) -> Result<Option<MsgPerson>, MsgError> {
        let name = self.first_text(fields, SENDER_NAMES, codepage, MAX_METADATA_STREAM_BYTES)?;
        let mut address = self.first_text(
            fields,
            SENDER_SMTP_ADDRESSES,
            codepage,
            MAX_METADATA_STREAM_BYTES,
        )?;
        let mut address_type = address.as_ref().map(|_| "SMTP".to_string());
        if address.is_none() {
            for &(email_id, type_id) in SENDER_EMAIL_ADDRESSES {
                if let Some(text) =
                    self.first_text(fields, &[email_id], codepage, MAX_METADATA_STREAM_BYTES)?
                {
                    address = Some(text);
                    address_type =
                        self.first_text(fields, &[type_id], codepage, MAX_METADATA_STREAM_BYTES)?;
                    break;
                }
            }
        }
        if name.is_none() && address.is_none() {
            return Ok(None);
        }
        Ok(Some(MsgPerson {
            name,
            address,
            address_type,
        }))
    }

    /// One recipient's address parts. The SMTP property is the address the
    /// writer actually used; the generic email property carries an X.500 DN
    /// alongside its own address type.
    fn person(&mut self, fields: &Fields, codepage: u32) -> Result<MsgPerson, MsgError> {
        let name = self.first_text(
            fields,
            &[PID_TAG_DISPLAY_NAME],
            codepage,
            MAX_METADATA_STREAM_BYTES,
        )?;
        let smtp = self.first_text(
            fields,
            &[PID_TAG_SMTP_ADDRESS],
            codepage,
            MAX_METADATA_STREAM_BYTES,
        )?;
        let (address, address_type) = match smtp {
            Some(address) => (Some(address), Some("SMTP".to_string())),
            None => {
                let address = self.first_text(
                    fields,
                    &[PID_TAG_EMAIL_ADDRESS],
                    codepage,
                    MAX_METADATA_STREAM_BYTES,
                )?;
                let address_type = if address.is_some() {
                    self.first_text(
                        fields,
                        &[PID_TAG_ADDRESS_TYPE],
                        codepage,
                        MAX_METADATA_STREAM_BYTES,
                    )?
                } else {
                    None
                };
                (address, address_type)
            }
        };
        Ok(MsgPerson {
            name,
            address,
            address_type,
        })
    }

    /// Whether the RTF property entry is present, reporting an unreadable
    /// flag or missing value stream without decompressing RTF. Presence is
    /// the raw structure fact; conversion separately refuses the unusable
    /// body, while structure must not hide either the presence or the loss.
    fn rtf_body_present(&mut self, fields: &Fields) -> Result<bool, MsgError> {
        let tag = property_tag(PID_TAG_RTF_COMPRESSED, PT_BINARY);
        let Some(entry) = fields.properties.get(tag) else {
            return Ok(false);
        };
        if !entry.readable() {
            self.lost::<()>(format!(
                "property {PID_TAG_RTF_COMPRESSED:#06X} is marked unreadable"
            ))?;
            return Ok(true);
        }
        let stream_name = substg_stream_name(PID_TAG_RTF_COMPRESSED, PT_BINARY);
        let present = self
            .index
            .find_child(fields.storage.unwrap_or(ROOT), &stream_name)
            .is_some_and(|entry| self.index.is_stream(entry));
        if present {
            return Ok(true);
        }
        self.lost::<()>(format!(
            "property {PID_TAG_RTF_COMPRESSED:#06X} has no value stream"
        ))?;
        Ok(true)
    }

    /// Record a loss when the root property header declares more items in a
    /// collection (`"recipient"` or `"attachment"`) than direct sub-storages
    /// were found.
    fn note_declared_count_mismatch(&mut self, declared: u32, found: usize, collection: &str) {
        if u64::try_from(found).is_ok_and(|count| u64::from(declared) > count) {
            let declared_suffix = if declared == 1 { "" } else { "s" };
            let storage_noun = if found == 1 { "storage" } else { "storages" };
            self.note(format!(
                "declared {declared} {collection}{declared_suffix} but found {found} {collection} {storage_noun}"
            ));
        }
    }

    /// The recipients partitioned by `PidTagRecipientType`. A recipient
    /// whose type is missing or unknown cannot be placed in To/Cc/Bcc
    /// without guessing, so it is reported as a loss and left out. The
    /// declared count and the actual sub-storage count share the cap; either
    /// one over it marks the payload truncated.
    fn recipients(&mut self, fields: &Fields, codepage: u32) -> Result<RecipientLists, MsgError> {
        let cap = MAX_RECIPIENT_COUNT as usize;
        let storages = self.collect_sub_storages(RECIPIENT_STORAGE_PREFIX, "recipient");
        let declared = fields.properties.declared_recipients;
        self.note_declared_count_mismatch(declared, storages.len(), "recipient");
        let truncated = storages.len() > cap || declared > MAX_RECIPIENT_COUNT;
        let mut lists = RecipientLists {
            truncated,
            ..Default::default()
        };
        for (position, &storage) in storages.iter().take(cap).enumerate() {
            let Some(recipient) = self.object_fields(storage, &format!("recipient {position}"))?
            else {
                continue;
            };
            let losses_before = self.loss_count();
            let target =
                match self.integer_property(&recipient.properties, PID_TAG_RECIPIENT_TYPE)? {
                    Some(RECIPIENT_TYPE_TO) => &mut lists.to,
                    Some(RECIPIENT_TYPE_CC) => &mut lists.cc,
                    Some(RECIPIENT_TYPE_BCC) => &mut lists.bcc,
                    _ => {
                        if self.loss_count() == losses_before {
                            self.note(format!("recipient {position} has no usable recipient type"));
                        }
                        continue;
                    }
                };
            target.push(self.person(&recipient, codepage)?);
        }
        Ok(lists)
    }

    /// The attachments' metadata, in the message's own attachment order. The
    /// payload stream is never opened: `size_bytes` is the container's
    /// declared length. The declared count and the actual sub-storage count
    /// share the cap; either one over it marks the payload truncated.
    fn attachments(
        &mut self,
        fields: &Fields,
        codepage: u32,
    ) -> Result<(Vec<MsgAttachment>, bool), MsgError> {
        let cap = MAX_ATTACHMENT_COUNT as usize;
        let storages = self.collect_sub_storages(ATTACHMENT_STORAGE_PREFIX, "attachment");
        let declared = fields.properties.declared_attachments;
        self.note_declared_count_mismatch(declared, storages.len(), "attachment");
        let truncated = storages.len() > cap || declared > MAX_ATTACHMENT_COUNT;
        let mut out = Vec::new();
        for &storage in storages.iter().take(cap) {
            let Some(index) =
                object_number(self.index.node_name(storage), ATTACHMENT_STORAGE_PREFIX)
            else {
                self.note("an attachment sub-storage name carries no object number".into());
                continue;
            };
            let Some(attachment) = self.object_fields(storage, &format!("attachment {index}"))?
            else {
                continue;
            };
            let filename = self.first_text(
                &attachment,
                &[
                    PID_TAG_ATTACH_LONG_FILENAME,
                    PID_TAG_ATTACH_SHORT_FILENAME,
                    PID_TAG_DISPLAY_NAME,
                ],
                codepage,
                MAX_METADATA_STREAM_BYTES,
            )?;
            let mime_type = self.first_text(
                &attachment,
                &[PID_TAG_ATTACH_MIME_TAG],
                codepage,
                MAX_METADATA_STREAM_BYTES,
            )?;
            let content_id = self.first_text(
                &attachment,
                &[PID_TAG_ATTACH_CONTENT_ID],
                codepage,
                MAX_METADATA_STREAM_BYTES,
            )?;
            let method = attachment_method(
                self.integer_property(&attachment.properties, PID_TAG_ATTACHMENT_METHOD)?,
            );
            let size_bytes = self.payload_size(storage, index, method);
            out.push(MsgAttachment {
                index,
                filename,
                mime_type,
                is_inline: content_id.is_some(),
                content_id,
                size_bytes,
                method,
            });
        }
        Ok((out, truncated))
    }

    /// The declared length of a by-value attachment's payload stream, read
    /// from the container's directory entry and never from the stream
    /// itself. An absent payload on a by-value attachment is the
    /// DLP-stripped shape and is noted; every other method keeps its payload
    /// elsewhere (an embedded message or OLE storage, or outside the
    /// container), so there is no size to declare.
    fn payload_size(&mut self, storage: NodeId, index: u32, method: &str) -> Option<u64> {
        if method != "by_value" {
            return None;
        }
        let stream_name = substg_stream_name(PID_TAG_ATTACH_DATA_BINARY, PT_BINARY);
        if let Some(entry) = self.index.find_child(storage, &stream_name)
            && let Some(len) = self.index.stream_len(entry)
        {
            return Some(len);
        }
        self.note(format!("attachment {index} payload stream is missing"));
        None
    }
}

/// The structure payload's recipients by recipient type, and whether the
/// cap stopped the walk.
#[derive(Default)]
struct RecipientLists {
    to: Vec<MsgPerson>,
    cc: Vec<MsgPerson>,
    bcc: Vec<MsgPerson>,
    truncated: bool,
}

/// `PidTagAttachMethod` to the surface's vocabulary. A missing or
/// unassigned value is `"other"`: the attachment exists, its storage shape
/// is simply not one this surface names.
fn attachment_method(method: Option<u32>) -> &'static str {
    match method {
        Some(1) => "by_value",
        Some(2..=4) => "reference",
        Some(5) => "embedded_msg",
        Some(6) => "ole",
        _ => "other",
    }
}

/// The object number a recipient/attachment sub-storage's name carries
/// (`__attach_version1.0_#0000000A` is 10), `None` when the suffix is not a
/// fixed-width hexadecimal number.
fn object_number(name: &str, prefix: &str) -> Option<u32> {
    let digits = name.strip_prefix(prefix)?;
    if digits.len() != OBJECT_NUMBER_DIGITS || !digits.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u32::from_str_radix(digits, 16).ok()
}

#[cfg(test)]
pub(crate) mod fixtures {
    //! Deterministic in-memory [MS-OXMSG] fixtures, built through
    //! `cfb`'s own writer so the container is spec-shaped. Shared by this
    //! module's tests and `documents_impl`'s routing tests.

    use std::io::{Cursor, Write};

    use cfb::CompoundFile;

    use super::{property_tag, substg_stream_name};

    /// The property flags a readable, writable writer sets.
    pub(crate) const READABLE_WRITABLE: u32 = 0x2 | 0x4;

    /// The property-stream header of an embedded message, shorter than a
    /// top-level message's 32-byte header because it omits the trailing
    /// reserved field ([MS-OXMSG] 2.4.1.2).
    pub(crate) const EMBEDDED_PROPERTY_HEADER_LEN: usize = 24;

    /// `PidTagAttachDataObject`: an embedded-message or OLE payload, the
    /// same property id as the by-value payload with the object type
    /// ([MS-OXMSG] 2.2.3.1).
    pub(crate) const PID_TAG_ATTACH_DATA_OBJECT: u16 = super::PID_TAG_ATTACH_DATA_BINARY;
    pub(crate) const PT_OBJECT: u16 = 0x000D;

    /// A UTF-16LE stream value with the protocol's terminating NUL.
    pub(crate) fn utf16le_stream(text: &str) -> Vec<u8> {
        let mut bytes: Vec<u8> = text.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.extend_from_slice(&[0, 0]);
        bytes
    }

    /// An incrementally built [MS-OXMSG] property table and its container.
    /// [`MsgBuilder::new`] builds a top-level message (the 32-byte root
    /// header), [`MsgBuilder::embedded`] an embedded message (the 24-byte
    /// header), and [`MsgBuilder::object`] one recipient or attachment
    /// sub-storage (the 8-byte object header); a message embeds any of them
    /// with [`MsgBuilder::storage`] or the recipient/attachment helpers.
    #[derive(Default)]
    pub(crate) struct MsgBuilder {
        header_len: usize,
        // 8 reserved, next recipient id, next attachment id, recipient
        // count, attachment count, 8 reserved.
        property_header: [u8; 32],
        entries: Vec<(u32, u32, [u8; 8])>,
        streams: Vec<(String, Vec<u8>)>,
        objects: Vec<(String, MsgBuilder)>,
        write_property_stream: bool,
        raw_property: Option<Vec<u8>>,
    }

    impl MsgBuilder {
        /// A message: the root property table ([MS-OXMSG] 2.4.2).
        pub(crate) fn new() -> Self {
            Self {
                header_len: super::ROOT_PROPERTY_HEADER_LEN,
                property_header: [0u8; 32],
                entries: Vec::new(),
                streams: Vec::new(),
                objects: Vec::new(),
                write_property_stream: true,
                raw_property: None,
            }
        }

        /// A recipient/attachment sub-storage's property table ([MS-OXMSG]
        /// 2.4.1.3): the shorter object header. A depth-0 embedded message is
        /// [`MsgBuilder::embedded`] nested in a storage instead (it is a
        /// message container of its own).
        pub(crate) fn object() -> Self {
            Self {
                header_len: super::OBJECT_PROPERTY_HEADER_LEN,
                ..Self::new()
            }
        }

        /// An embedded message container: a message of its own whose
        /// property table carries the 24-byte embedded header
        /// ([MS-OXMSG] 2.4.1.2). It is nested in an attachment's
        /// `__substg1.0_3701000D` storage.
        pub(crate) fn embedded() -> Self {
            Self {
                header_len: EMBEDDED_PROPERTY_HEADER_LEN,
                ..Self::new()
            }
        }

        pub(crate) fn declared_counts(&mut self, recipients: u32, attachments: u32) -> &mut Self {
            self.property_header[16..20].copy_from_slice(&recipients.to_le_bytes());
            self.property_header[20..24].copy_from_slice(&attachments.to_le_bytes());
            self
        }

        /// Omit the property stream, the shape of a sub-storage whose
        /// metadata cannot be read at all.
        pub(crate) fn without_property_stream(&mut self) -> &mut Self {
            self.write_property_stream = false;
            self
        }

        fn variable(&mut self, id: u16, typ: u16, value: Vec<u8>, flags: u32) -> &mut Self {
            let tag = property_tag(id, typ);
            // A variable-length entry's inline bytes are its Size then
            // Reserved ([MS-OXMSG] 2.4.2.2); the value lives in the substg
            // stream, and Size counts the stream's bytes as written,
            // terminator included.
            let mut inline = [0u8; 8];
            inline[..4].copy_from_slice(&(value.len() as u32).to_le_bytes());
            self.entries.push((tag, flags, inline));
            self.streams.push((substg_stream_name(id, typ), value));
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

        /// A raw stream, relative to this table's storage.
        pub(crate) fn raw_stream(&mut self, name: &str, bytes: &[u8]) -> &mut Self {
            self.streams.push((name.to_string(), bytes.to_vec()));
            self
        }

        /// Replace the generated property table with caller-supplied bytes,
        /// so a test can hand-write entries without this builder's tag
        /// helper.
        pub(crate) fn raw_property_stream(&mut self, bytes: &[u8]) -> &mut Self {
            self.raw_property = Some(bytes.to_vec());
            self
        }

        /// Embed a named sub-storage with its own table — a recipient, an
        /// attachment, or an embedded message's `__substg1.0_3701000D`
        /// storage.
        pub(crate) fn storage(&mut self, name: &str, table: MsgBuilder) -> &mut Self {
            self.objects.push((name.to_string(), table));
            self
        }

        /// Embed a recipient sub-storage.
        pub(crate) fn recipient(&mut self, index: u32, table: MsgBuilder) -> &mut Self {
            self.storage(
                &format!("{}{index:08X}", super::RECIPIENT_STORAGE_PREFIX),
                table,
            )
        }

        /// Embed an attachment sub-storage.
        pub(crate) fn attachment(&mut self, index: u32, table: MsgBuilder) -> &mut Self {
            self.storage(
                &format!("{}{index:08X}", super::ATTACHMENT_STORAGE_PREFIX),
                table,
            )
        }

        fn property_stream(&self) -> Vec<u8> {
            if let Some(raw) = &self.raw_property {
                return raw.clone();
            }
            let mut out = self.property_header[..self.header_len].to_vec();
            for (tag, flags, value) in &self.entries {
                out.extend_from_slice(&tag.to_le_bytes());
                out.extend_from_slice(&flags.to_le_bytes());
                out.extend_from_slice(value);
            }
            out
        }

        /// Build the CFB v3 container. The root properties stream is always
        /// present (even with no entries) because [MS-OXMSG] requires it.
        pub(crate) fn build(&self) -> Vec<u8> {
            self.build_with_version(cfb::Version::V3)
        }

        pub(crate) fn build_with_version(&self, version: cfb::Version) -> Vec<u8> {
            let mut compound: CompoundFile<Cursor<Vec<u8>>> =
                CompoundFile::create_with_version(version, Cursor::new(Vec::new()))
                    .expect("an in-memory CFB writer is infallible");
            self.write_into(&mut compound, "");
            compound.into_inner().into_inner()
        }

        fn write_into(&self, compound: &mut CompoundFile<Cursor<Vec<u8>>>, prefix: &str) {
            if self.write_property_stream {
                write_stream(
                    compound,
                    &format!("{prefix}{}", super::PROPERTY_STREAM_NAME),
                    &self.property_stream(),
                );
            }
            for (name, bytes) in &self.streams {
                write_stream(compound, &format!("{prefix}{name}"), bytes);
            }
            for (name, object) in &self.objects {
                let path = format!("{prefix}{name}");
                compound
                    .create_storage(&path)
                    .expect("the fixture storage name is valid");
                object.write_into(compound, &format!("{path}/"));
            }
        }
    }

    fn write_stream(compound: &mut CompoundFile<Cursor<Vec<u8>>>, name: &str, bytes: &[u8]) {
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
    use std::io::{Read, Write};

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
    fn header_difat_rejects_fat_sector_id_out_of_range_and_accepts_last_sector() {
        const SECTOR: usize = 512;
        // Build a 2-sector CFB where sector 0 is the directory and sector 1
        // (exact boundary total_sectors - 1) is the sole FAT sector.
        let mut bytes = vec![0u8; SECTOR * 3];
        bytes[..8].copy_from_slice(&CFB_MAGIC);
        bytes[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
        bytes[26..28].copy_from_slice(&3u16.to_le_bytes());
        bytes[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
        bytes[30..32].copy_from_slice(&9u16.to_le_bytes());
        bytes[32..34].copy_from_slice(&6u16.to_le_bytes());
        bytes[44..48].copy_from_slice(&1u32.to_le_bytes()); // num_fat_sectors = 1
        bytes[48..52].copy_from_slice(&0u32.to_le_bytes()); // first_dir_sector = 0
        bytes[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[60..64].copy_from_slice(&CFB_END_OF_CHAIN.to_le_bytes());
        bytes[68..72].copy_from_slice(&CFB_END_OF_CHAIN.to_le_bytes());
        bytes[72..76].copy_from_slice(&0u32.to_le_bytes());
        for slot in 0..HEADER_DIFAT_ENTRIES {
            let value = if slot == 0 { 1u32 } else { CFB_FREE_SECTOR };
            let at = HEADER_DIFAT + 4 * slot;
            bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
        }
        // Sector 0 (offset 512): root directory entry.
        write_directory_entry(&mut bytes[SECTOR..], "Root Entry", 5, u32::MAX);
        // Sector 1 (offset 1024, id == total_sectors - 1 == 1): FAT.
        let fat_at = SECTOR * 2;
        for entry in 0..(SECTOR / 4) {
            let value = match entry {
                0 => CFB_END_OF_CHAIN,
                1 => 0xFFFF_FFFD,
                _ => CFB_FREE_SECTOR,
            };
            bytes[fat_at + entry * 4..fat_at + entry * 4 + 4].copy_from_slice(&value.to_le_bytes());
        }

        // Exact valid boundary: FAT sector id == total_sectors - 1 (1 == 2 - 1).
        check_ole_directory(&bytes).unwrap();
        open_guarded(Cursor::new(&bytes)).unwrap();

        // One byte shorter drops total_sectors from 2 to 1, making id == total_sectors.
        let mut truncated = bytes.clone();
        truncated.pop();
        let err = check_ole_directory(&truncated).unwrap_err();
        assert!(
            err.to_string()
                .contains("the header's DIFAT names a FAT sector past the end of the file"),
            "{err}"
        );

        // Explicit out-of-range ids (== total_sectors and > CFB_MAX_REGULAR_SECTOR).
        let total_sectors = (bytes.len() / SECTOR - 1) as u32;
        for bad_id in [total_sectors, CFB_END_OF_CHAIN, CFB_MAX_REGULAR_SECTOR + 1] {
            let mut bad = bytes.clone();
            bad[HEADER_DIFAT..HEADER_DIFAT + 4].copy_from_slice(&bad_id.to_le_bytes());
            let err = check_ole_directory(&bad).unwrap_err();
            assert!(
                err.to_string()
                    .contains("the header's DIFAT names a FAT sector past the end of the file"),
                "bad_id={bad_id:#x}: {err}"
            );
        }
    }

    #[test]
    fn difat_chain_rejects_invalid_and_out_of_range_fat_sector_ids() {
        const SECTOR: usize = 512;
        let base = directory_chain_fixture_with_gap(1, 14_000);
        let fat_sectors = le32(&base, HEADER_NUM_FAT_SECTORS).unwrap() as usize;
        assert!(fat_sectors > HEADER_DIFAT_ENTRIES);
        let first_difat = le32(&base, HEADER_FIRST_DIFAT_SECTOR).unwrap() as usize;
        let first_slot_at = SECTOR * (first_difat + 1);
        let total_sectors = (base.len() / SECTOR - 1) as u32;

        for bad_id in [
            CFB_FREE_SECTOR,
            CFB_END_OF_CHAIN,
            CFB_MAX_REGULAR_SECTOR + 1,
            total_sectors,
        ] {
            let mut bad = base.clone();
            bad[first_slot_at..first_slot_at + 4].copy_from_slice(&bad_id.to_le_bytes());
            let err = check_ole_directory(&bad).unwrap_err();
            assert!(
                err.to_string()
                    .contains("the DIFAT chain has an invalid FAT sector id"),
                "bad_id={bad_id:#x}: {err}"
            );
        }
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
    fn lzfu_back_reference_reads_across_the_4kib_ring_buffer_wrap() {
        // 4,100 literals starting from LZFU_INITIAL_WRITE_POSITION (207) cross
        // 4,096 and wrap past index 0, overwriting the initial 207-byte
        // dictionary and landing at write_position = (207 + 4100) & 4095 = 211.
        const LITERAL_COUNT: usize = 4_100;
        const REF_OFFSET: usize = 4_090;
        const REF_LEN: usize = 12;

        let literals: Vec<u8> = (0..LITERAL_COUNT)
            .map(|i| ((i * 37 + (i / 251) * 13 + 7) & 0xFF) as u8)
            .collect();

        let mut contents = Vec::new();
        let full_chunks = LITERAL_COUNT / 8;
        for chunk in 0..full_chunks {
            contents.push(0x00);
            contents.extend_from_slice(&literals[chunk * 8..(chunk + 1) * 8]);
        }
        // Final group: 4 literals (bits 0..4 = 0), 1 back-reference across
        // 4090..4096 -> 0..6 (bit 4 = 1), and ENDRUN at write_position = 223
        // (bit 5 = 1).
        let remainder = &literals[full_chunks * 8..];
        assert_eq!(remainder.len(), 4);
        let end_write_pos =
            (LZFU_INITIAL_WRITE_POSITION + LITERAL_COUNT + REF_LEN) & LZFU_DICTIONARY_MASK;
        assert_eq!(end_write_pos, 223);
        let back_ref = u16::try_from((REF_OFFSET << 4) | (REF_LEN - 2)).unwrap();
        let end_ref = u16::try_from(end_write_pos << 4).unwrap();
        contents.push(0b0011_0000);
        contents.extend_from_slice(remainder);
        contents.extend_from_slice(&back_ref.to_be_bytes());
        contents.extend_from_slice(&end_ref.to_be_bytes());

        let raw_size = u32::try_from(LITERAL_COUNT + REF_LEN).unwrap();
        let comp_size = u32::try_from(contents.len() + RTF_COMPSIZE_HEADER_TAIL).unwrap();
        let mut stream = Vec::new();
        stream.extend_from_slice(&comp_size.to_le_bytes());
        stream.extend_from_slice(&raw_size.to_le_bytes());
        stream.extend_from_slice(RTF_COMPTYPE_COMPRESSED);
        stream.extend_from_slice(&rtf_crc32(&contents).to_le_bytes());
        stream.extend_from_slice(&contents);

        // dictionary[4090..4096] holds literals[3883..3889] and
        // dictionary[0..6] holds literals[3889..3895].
        let wrap_start = REF_OFFSET - LZFU_INITIAL_WRITE_POSITION;
        let mut expected = literals.clone();
        expected.extend_from_slice(&literals[wrap_start..wrap_start + REF_LEN]);
        assert_eq!(expected.len(), LITERAL_COUNT + REF_LEN);

        assert_eq!(decompress_rtf(&stream).unwrap(), expected);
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
    fn lzfu_output_stops_at_the_declared_size() {
        // Two literals followed by ENDRUN at the then-current write position
        // (207 + 2 = 209). The exact declaration succeeds; one byte less
        // must stop the second literal rather than returning an over-cap vec.
        let contents = [0x04, b'A', b'B', 0x0D, 0x10];
        let stream = |raw_size: u32| {
            let mut out = Vec::new();
            out.extend_from_slice(
                &u32::try_from(contents.len() + RTF_COMPSIZE_HEADER_TAIL)
                    .unwrap()
                    .to_le_bytes(),
            );
            out.extend_from_slice(&raw_size.to_le_bytes());
            out.extend_from_slice(RTF_COMPTYPE_COMPRESSED);
            out.extend_from_slice(&rtf_crc32(&contents).to_le_bytes());
            out.extend_from_slice(&contents);
            out
        };

        assert_eq!(decompress_rtf(&stream(2)).unwrap(), b"AB");
        let err = decompress_rtf(&stream(1)).unwrap_err();
        assert!(
            err.to_string().contains("exceeds the 1-byte declared size"),
            "{err}"
        );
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
    fn the_codepage_map_covers_the_protocol_vocabulary_and_leaves_unassigned_ids_unknown() {
        let name = |codepage| decoder_for_codepage(codepage).map(encoding_rs::Encoding::name);
        assert_eq!(name(1252), Some("windows-1252"));
        assert_eq!(name(65001), Some("UTF-8"));
        assert_eq!(name(932), Some("Shift_JIS"));
        assert_eq!(name(936), Some("GBK"));
        assert_eq!(name(949), Some("EUC-KR"));
        assert_eq!(name(950), Some("Big5"));
        assert_eq!(name(28591), Some("windows-1252"));
        assert_eq!(name(28592), Some("ISO-8859-2"));
        assert_eq!(name(28603), Some("ISO-8859-13"));
        assert_eq!(name(28605), Some("ISO-8859-15"));
        for unassigned in [28600, 28601, 28604, 0xDEAD] {
            assert_eq!(name(unassigned), None, "codepage {unassigned}");
            // The fallback decodes the protocol's default single-byte set.
            assert_eq!(decode_codepage(b"\xe9", unassigned), "é");
        }
    }

    #[test]
    fn a_trailing_partial_property_entry_fails_closed() {
        // A property stream is a 32-byte header plus whole 16-byte entries;
        // a leftover byte is corruption, not padding to ignore.
        let err = Properties::parse_root(&[0u8; 33]).unwrap_err();
        assert!(matches!(err, MsgError::CorruptProperties(_)), "got {err:?}");
        assert!(err.to_string().contains("partial entry"), "{err}");
    }

    /// One hand-written 16-byte [MS-OXMSG] 2.4.2.1/2.4.2.2 property entry:
    /// `tag` is the four tag wire bytes, so the caller states the word order
    /// literally instead of going through [`property_tag`].
    fn wire_entry(tag: [u8; 4], flags: u32, inline: [u8; 8]) -> Vec<u8> {
        let mut entry = tag.to_vec();
        entry.extend_from_slice(&flags.to_le_bytes());
        entry.extend_from_slice(&inline);
        entry
    }

    /// The inline half of a variable-length entry: Size then Reserved.
    fn variable_size(size: u32) -> [u8; 8] {
        let mut inline = [0u8; 8];
        inline[..4].copy_from_slice(&size.to_le_bytes());
        inline
    }

    /// The inline half of a fixed-length `PtypInteger32` entry.
    fn inline_u32(value: u32) -> [u8; 8] {
        let mut inline = [0u8; 8];
        inline[..4].copy_from_slice(&value.to_le_bytes());
        inline
    }

    /// The 32-byte root property-stream header with its declared collection
    /// counts. Every object header in these fixtures is all zeros.
    fn root_property_header(recipients: u32, attachments: u32) -> Vec<u8> {
        let mut header = vec![0u8; ROOT_PROPERTY_HEADER_LEN];
        header[16..20].copy_from_slice(&recipients.to_le_bytes());
        header[20..24].copy_from_slice(&attachments.to_le_bytes());
        header
    }

    /// Read one stream out of a fixture container.
    fn container_stream(bytes: &[u8], path: &str) -> Vec<u8> {
        let mut container =
            cfb::CompoundFile::open(Cursor::new(bytes)).expect("the fixture container opens");
        let mut stream = container
            .open_stream(path)
            .expect("the fixture writes the stream");
        let mut buffer = Vec::new();
        stream
            .read_to_end(&mut buffer)
            .expect("an in-memory stream reads to the end");
        buffer
    }

    #[test]
    fn raw_type_then_id_wire_bytes_resolve_every_property_in_both_lanes() {
        // Every tag is a literal [MS-OXCDATA] property tag: the type in
        // wire bytes 0..2, the property id in bytes 2..4. None of the tag
        // bytes passes through `property_tag` or the builder's typed
        // property helpers, so a reader and a fixture cannot share an
        // inversion and still pass.
        // Outlook can omit the stream's terminating NUL while Size still
        // accounts for it.
        let subject: Vec<u8> = "Raw subject"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let body = b"caf\xc3\xa9 body\0".to_vec();
        let html = b"<p>caf\xe9</p>".to_vec();
        let mut table = root_property_header(1, 1);
        table.extend(wire_entry(
            [0x1F, 0x00, 0x37, 0x00],
            READABLE_WRITABLE,
            variable_size(subject.len() as u32 + 2),
        ));
        table.extend(wire_entry(
            [0x40, 0x00, 0x39, 0x00],
            READABLE_WRITABLE,
            134_411_343_950_000_000u64.to_le_bytes(),
        ));
        // Distinct codepages make both integer widths observable: the
        // Integer32 message codepage decodes the UTF-8 plain body, while
        // the Integer16 internet codepage decodes the CP1252 HTML body.
        table.extend(wire_entry(
            [0x03, 0x00, 0xFD, 0x3F],
            READABLE_WRITABLE,
            inline_u32(65001),
        ));
        // PtypInteger16: the value is the low two bytes, and the reserved
        // half's arbitrary contents must not leak into it.
        table.extend(wire_entry(
            [0x02, 0x00, 0xDE, 0x3F],
            READABLE_WRITABLE,
            [0xE4, 0x04, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF],
        ));
        table.extend(wire_entry(
            [0x1E, 0x00, 0x00, 0x10],
            READABLE_WRITABLE,
            variable_size(body.len() as u32),
        ));
        table.extend(wire_entry(
            [0x02, 0x01, 0x13, 0x10],
            READABLE_WRITABLE,
            variable_size(html.len() as u32),
        ));

        let mut recipient_table = vec![0u8; OBJECT_PROPERTY_HEADER_LEN];
        let display_name = utf16le_stream("Raw recipient");
        recipient_table.extend(wire_entry(
            [0x03, 0x00, 0x15, 0x0C],
            READABLE_WRITABLE,
            inline_u32(1),
        ));
        recipient_table.extend(wire_entry(
            [0x1F, 0x00, 0x01, 0x30],
            READABLE_WRITABLE,
            variable_size(display_name.len() as u32),
        ));
        let mut recipient = MsgBuilder::object();
        recipient
            .raw_property_stream(&recipient_table)
            .raw_stream("__substg1.0_3001001F", &display_name);

        let mut attachment_table = vec![0u8; OBJECT_PROPERTY_HEADER_LEN];
        let filename = utf16le_stream("raw.bin");
        attachment_table.extend(wire_entry(
            [0x03, 0x00, 0x05, 0x37],
            READABLE_WRITABLE,
            inline_u32(1),
        ));
        attachment_table.extend(wire_entry(
            [0x1F, 0x00, 0x07, 0x37],
            READABLE_WRITABLE,
            variable_size(filename.len() as u32),
        ));
        let mut attachment = MsgBuilder::object();
        attachment
            .raw_property_stream(&attachment_table)
            .raw_stream("__substg1.0_3707001F", &filename)
            .raw_stream("__substg1.0_37010102", b"payload");

        let mut builder = MsgBuilder::new();
        builder
            .raw_property_stream(&table)
            .raw_stream("__substg1.0_0037001F", &subject)
            .raw_stream("__substg1.0_1000001E", &body)
            .raw_stream("__substg1.0_10130102", &html)
            .recipient(0, recipient)
            .attachment(0, attachment);
        let bytes = builder.build();

        let message = parse(&bytes).expect("the hand-written message converts");
        assert_eq!(message.header.subject.as_deref(), Some("Raw subject"));
        assert_eq!(message.header.date.as_deref(), Some("2026-12-07T16:26:35Z"));
        assert_eq!(message.body, Body::Html("<p>café</p>".into()));

        let structure = structure(&bytes).expect("the hand-written message extracts");
        assert_eq!(structure.subject.as_deref(), Some("Raw subject"));
        assert_eq!(structure.sent_at.as_deref(), Some("2026-12-07T16:26:35Z"));
        assert_eq!(structure.body_format, "html");
        assert_eq!(structure.body_html.as_deref(), Some("<p>café</p>"));
        assert_eq!(structure.body_text.as_deref(), Some("café body"));
        assert_eq!(structure.to.len(), 1);
        assert_eq!(structure.to[0].name.as_deref(), Some("Raw recipient"));
        assert_eq!(structure.attachments.len(), 1);
        assert_eq!(
            structure.attachments[0].filename.as_deref(),
            Some("raw.bin")
        );
        assert_eq!(structure.attachments[0].method, "by_value");
        assert_eq!(structure.attachments[0].size_bytes, Some(7));
        assert!(structure.unreadable_parts.is_empty());
    }

    #[test]
    fn inverted_id_then_type_wire_bytes_match_no_property() {
        // The pre-fix on-disk layout, written literally: the id in wire
        // bytes 0..2 and the type in bytes 2..4. The value streams exist
        // under their spec names, so only the tag word order can be what
        // fails to match them.
        let mut table = root_property_header(1, 0);
        table.extend(wire_entry(
            [0x37, 0x00, 0x1F, 0x00],
            READABLE_WRITABLE,
            variable_size(utf16le_stream("inverted").len() as u32),
        ));
        let mut recipient_table = vec![0u8; OBJECT_PROPERTY_HEADER_LEN];
        recipient_table.extend(wire_entry(
            [0x15, 0x0C, 0x03, 0x00],
            READABLE_WRITABLE,
            inline_u32(1),
        ));
        let mut recipient = MsgBuilder::object();
        recipient.raw_property_stream(&recipient_table);
        let mut builder = MsgBuilder::new();
        builder
            .raw_property_stream(&table)
            .raw_stream("__substg1.0_0037001F", &utf16le_stream("inverted"))
            .recipient(0, recipient);
        let bytes = builder.build();

        let message = parse(&bytes).expect("an unmatched property is not an error");
        assert_eq!(message.header.subject, None);
        assert_eq!(message.body, Body::None);

        let structure = structure(&bytes).expect("the container is well formed");
        assert_eq!(structure.subject, None);
        assert_eq!(structure.body_format, "none");
        assert!(structure.to.is_empty());
        assert_eq!(
            structure.unreadable_parts,
            vec!["recipient 0 has no usable recipient type".to_string()]
        );
    }

    #[test]
    fn the_fixture_builder_writes_the_type_then_id_wire_layout() {
        let bytes = MsgBuilder::new().string(PID_TAG_SUBJECT, "subject").build();
        let table = container_stream(&bytes, PROPERTY_STREAM_NAME);
        assert_eq!(table.len(), ROOT_PROPERTY_HEADER_LEN + 16);
        let entry = &table[ROOT_PROPERTY_HEADER_LEN..];
        // Wire bytes 0..2 are the type and bytes 2..4 the property id.
        assert_eq!(&entry[..4], &[0x1F, 0x00, 0x37, 0x00]);
        assert_eq!(&entry[4..8], &READABLE_WRITABLE.to_le_bytes());
        // A variable entry carries Size then a zero Reserved field.
        assert_eq!(
            &entry[8..12],
            &(utf16le_stream("subject").len() as u32).to_le_bytes()
        );
        assert_eq!(&entry[12..16], &[0u8; 4]);

        let mut forwarded = MsgBuilder::embedded();
        forwarded.string(PID_TAG_SUBJECT, "nested");
        let mut attachment = MsgBuilder::object();
        attachment.storage("__substg1.0_3701000D", forwarded);
        let mut outer = MsgBuilder::new();
        outer.attachment(0, attachment);
        let nested = container_stream(
            &outer.build(),
            "__attach_version1.0_#00000000/__substg1.0_3701000D/__properties_version1.0",
        );
        // The embedded header is 24 bytes, plus the one generated entry.
        assert_eq!(nested.len(), 24 + 16);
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
    fn a_version_four_message_uses_its_large_sector_layout() {
        let bytes = MsgBuilder::new()
            .string(PID_TAG_SUBJECT, "CFB v4")
            .string(PID_TAG_BODY, "large-sector body")
            .build_with_version(cfb::Version::V4);

        assert!(is_msg_ole(&bytes));
        let message = parse(&bytes).expect("a CFB v4 message parses");
        assert_eq!(message.header.subject.as_deref(), Some("CFB v4"));
        assert_eq!(message.body, Body::Plain("large-sector body".into()));
        assert_eq!(
            structure(&bytes).unwrap().body_text.as_deref(),
            Some("large-sector body")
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
    fn conversion_falls_back_to_delivery_time_when_submission_is_unset() {
        for submission in [None, Some(0)] {
            let mut builder = MsgBuilder::new();
            builder.time(PID_TAG_MESSAGE_DELIVERY_TIME, 134_411_344_000_000_000);
            if let Some(ticks) = submission {
                builder.time(PID_TAG_CLIENT_SUBMIT_TIME, ticks);
            }

            let message = parse(&builder.build()).unwrap();

            assert_eq!(message.header.date.as_deref(), Some("2026-12-07T16:26:40Z"));
        }
    }

    #[test]
    fn the_body_priority_is_html_then_rtf_then_plain() {
        let html = "<p>from html</p>";
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_HTML, html.as_bytes())
            .binary(PID_TAG_RTF_COMPRESSED, MS_OXRTFCP_EXAMPLE_1)
            .string(PID_TAG_BODY, "from plain")
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html(html.into()),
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
            .raw_stream("__substg1.0_1000001E", &[0x00, 0x41, 0x00, 0x00])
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
            Body::Html("<p>café</p>".into())
        );
    }

    #[test]
    fn html_body_without_codepages_decodes_utf8_in_both_lanes() {
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_HTML, b"<p>caf\xc3\xa9</p>")
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html("<p>café</p>".into())
        );
        let parsed = structure(&bytes).unwrap();
        assert_eq!(parsed.body_html.as_deref(), Some("<p>café</p>"));
        assert!(parsed.unreadable_parts.is_empty());
    }

    #[test]
    fn html_body_without_codepages_honors_meta_charset() {
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_HTML, b"<meta charset=windows-1252><p>caf\xe9</p>")
            .build();
        let expected = "<meta charset=windows-1252><p>café</p>";
        assert_eq!(parse(&bytes).unwrap().body, Body::Html(expected.into()));
        let parsed = structure(&bytes).unwrap();
        assert_eq!(parsed.body_html.as_deref(), Some(expected));
        assert!(parsed.unreadable_parts.is_empty());
    }

    #[test]
    fn explicit_codepage_overrides_html_meta_and_utf8_sniffing() {
        let html = b"<meta charset=utf-8><p>caf\xe9</p>";
        let expected = "<meta charset=utf-8><p>café</p>";

        let internet = MsgBuilder::new()
            .integer(PID_TAG_INTERNET_CODEPAGE, 1252)
            .binary(PID_TAG_HTML, html)
            .build();
        assert_eq!(parse(&internet).unwrap().body, Body::Html(expected.into()));
        assert_eq!(
            structure(&internet).unwrap().body_html.as_deref(),
            Some(expected)
        );

        let message = MsgBuilder::new()
            .integer(PID_TAG_MESSAGE_CODEPAGE, 1252)
            .binary(PID_TAG_HTML, html)
            .build();
        assert_eq!(parse(&message).unwrap().body, Body::Html(expected.into()));
        assert_eq!(
            structure(&message).unwrap().body_html.as_deref(),
            Some(expected)
        );
    }

    #[test]
    fn explicit_codepage_overrides_valid_utf8_html_bytes() {
        let bytes = MsgBuilder::new()
            .integer(PID_TAG_INTERNET_CODEPAGE, 1252)
            .binary(PID_TAG_HTML, b"<p>caf\xc3\xa9</p>")
            .build();
        let expected = "<p>cafÃ©</p>";
        assert_eq!(parse(&bytes).unwrap().body, Body::Html(expected.into()));
        assert_eq!(
            structure(&bytes).unwrap().body_html.as_deref(),
            Some(expected)
        );
    }

    #[test]
    fn html_body_without_codepages_strips_utf8_bom_and_overrides_meta() {
        let bytes = MsgBuilder::new()
            .binary(
                PID_TAG_HTML,
                b"\xef\xbb\xbf<meta charset=windows-1252><p>caf\xc3\xa9</p>",
            )
            .build();
        let expected = "<meta charset=windows-1252><p>café</p>";
        assert_eq!(parse(&bytes).unwrap().body, Body::Html(expected.into()));
        let parsed = structure(&bytes).unwrap();
        assert_eq!(parsed.body_html.as_deref(), Some(expected));
        assert!(parsed.unreadable_parts.is_empty());
    }

    #[test]
    fn the_html_body_precedence_is_binary_then_unicode_then_string8() {
        let all = MsgBuilder::new()
            .binary(PID_TAG_HTML, b"<p>binary</p>")
            .string(PID_TAG_HTML, "<p>unicode</p>")
            .string8(PID_TAG_HTML, b"<p>string8</p>")
            .build();
        assert_eq!(
            parse(&all).unwrap().body,
            Body::Html("<p>binary</p>".into())
        );
        assert_eq!(
            structure(&all).unwrap().body_html.as_deref(),
            Some("<p>binary</p>")
        );

        let strings = MsgBuilder::new()
            .string(PID_TAG_HTML, "<p>unicode</p>")
            .string8(PID_TAG_HTML, b"<p>string8</p>")
            .build();
        assert_eq!(
            parse(&strings).unwrap().body,
            Body::Html("<p>unicode</p>".into())
        );
        assert_eq!(
            structure(&strings).unwrap().body_html.as_deref(),
            Some("<p>unicode</p>")
        );

        let string8 = MsgBuilder::new()
            .string8(PID_TAG_HTML, b"<p>string8</p>")
            .build();
        assert_eq!(
            parse(&string8).unwrap().body,
            Body::Html("<p>string8</p>".into())
        );
        assert_eq!(
            structure(&string8).unwrap().body_html.as_deref(),
            Some("<p>string8</p>")
        );
    }

    #[test]
    fn a_valid_html_spelling_does_not_read_broken_lower_spellings() {
        // The binary value is readable, so the two lower entries with no
        // value stream are never consulted and cost no loss record.
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_HTML, b"<p>binary</p>")
            .raw_entry(PID_TAG_HTML, PT_STRING, READABLE_WRITABLE, [0u8; 8])
            .raw_entry(PID_TAG_HTML, PT_STRING8, READABLE_WRITABLE, [0u8; 8])
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html("<p>binary</p>".into())
        );
        let parsed = structure(&bytes).unwrap();
        assert_eq!(parsed.body_html.as_deref(), Some("<p>binary</p>"));
        assert!(
            parsed.unreadable_parts.is_empty(),
            "{:?}",
            parsed.unreadable_parts
        );

        // The Unicode value likewise owns the property without consulting a
        // damaged String8 entry below it.
        let bytes = MsgBuilder::new()
            .string(PID_TAG_HTML, "<p>unicode</p>")
            .raw_entry(PID_TAG_HTML, PT_STRING8, READABLE_WRITABLE, [0u8; 8])
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html("<p>unicode</p>".into())
        );
        let parsed = structure(&bytes).unwrap();
        assert_eq!(parsed.body_html.as_deref(), Some("<p>unicode</p>"));
        assert!(parsed.unreadable_parts.is_empty());
    }

    #[test]
    fn a_present_html_spelling_with_no_stream_is_the_sole_owner() {
        for typ in HTML_SPELLINGS {
            let mut builder = MsgBuilder::new();
            builder.raw_entry(PID_TAG_HTML, *typ, READABLE_WRITABLE, [0u8; 8]);
            match *typ {
                PT_BINARY => {
                    builder.string(PID_TAG_HTML, "<p>unicode</p>");
                    builder.string8(PID_TAG_HTML, b"<p>string8</p>");
                }
                PT_STRING => {
                    builder.string8(PID_TAG_HTML, b"<p>string8</p>");
                }
                _ => {}
            }
            builder.string(PID_TAG_BODY, "plain body");
            let bytes = builder.build();

            let err = parse(&bytes).unwrap_err();
            assert!(
                err.to_string()
                    .contains("property 0x1013 has no value stream"),
                "spelling {typ:#06X}: {err}"
            );
            let parsed = structure(&bytes).unwrap();
            assert_eq!(parsed.body_html, None, "spelling {typ:#06X}");
            assert_eq!(parsed.body_format, "plain", "spelling {typ:#06X}");
            assert_eq!(
                parsed.unreadable_parts,
                vec!["property 0x1013 has no value stream".to_string()],
                "spelling {typ:#06X}"
            );
        }
    }

    #[test]
    fn an_unreadable_html_spelling_owns_the_property_rather_than_a_lower_one() {
        for typ in HTML_SPELLINGS {
            let mut builder = MsgBuilder::new();
            builder.raw_entry(PID_TAG_HTML, *typ, 0x4, [0u8; 8]);
            match *typ {
                PT_BINARY => {
                    builder.string(PID_TAG_HTML, "<p>unicode</p>");
                    builder.string8(PID_TAG_HTML, b"<p>string8</p>");
                }
                PT_STRING => {
                    builder.string8(PID_TAG_HTML, b"<p>string8</p>");
                }
                _ => {}
            }
            builder.string(PID_TAG_BODY, "plain body");
            let bytes = builder.build();

            let err = parse(&bytes).unwrap_err();
            assert!(matches!(err, MsgError::Corrupt(_)), "got {err:?}");
            assert!(err.to_string().contains("unreadable"), "{err}");

            let parsed = structure(&bytes).unwrap();
            assert_eq!(parsed.body_html, None, "spelling {typ:#06X}");
            assert_eq!(parsed.body_format, "plain", "spelling {typ:#06X}");
            assert_eq!(
                parsed.unreadable_parts,
                vec!["property 0x1013 is marked unreadable".to_string()],
                "spelling {typ:#06X}"
            );
        }
    }

    #[test]
    fn a_utf16_html_body_decodes_once_and_keeps_meta_charset_literal() {
        // The Unicode spelling is UTF-16LE by definition, so explicit
        // codepages and an in-band <meta charset> do not steer decoding, and
        // <meta charset> survives as literal content.
        let expected = "<meta charset=windows-1252><p>café 日本</p>";
        for codepages in [
            &[][..],
            &[(PID_TAG_INTERNET_CODEPAGE, 1252)][..],
            &[(PID_TAG_INTERNET_CODEPAGE, 932)][..],
            &[(PID_TAG_INTERNET_CODEPAGE, 1251)][..],
            &[(PID_TAG_MESSAGE_CODEPAGE, 1252)][..],
        ] {
            let mut builder = MsgBuilder::new();
            for &(prop_id, codepage) in codepages {
                builder.integer(prop_id, codepage);
            }
            let bytes = builder
                .string(
                    PID_TAG_HTML,
                    "\u{FEFF}<meta charset=windows-1252><p>café 日本</p>",
                )
                .build();
            assert_eq!(
                parse(&bytes).unwrap().body,
                Body::Html(expected.into()),
                "codepages {codepages:?}"
            );
            let parsed = structure(&bytes).unwrap();
            assert_eq!(
                parsed.body_html.as_deref(),
                Some(expected),
                "codepages {codepages:?}"
            );
            assert!(
                parsed.unreadable_parts.is_empty(),
                "codepages {codepages:?}"
            );
        }
    }

    #[test]
    fn a_utf16_html_body_drops_an_odd_trailing_byte() {
        let mut stream = utf16le_stream("<p>café</p>");
        stream.push(0x41);
        let bytes = MsgBuilder::new()
            .raw_entry(PID_TAG_HTML, PT_STRING, READABLE_WRITABLE, [0u8; 8])
            .raw_stream(&substg_stream_name(PID_TAG_HTML, PT_STRING), &stream)
            .build();
        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html("<p>café</p>".into())
        );
        assert_eq!(
            structure(&bytes).unwrap().body_html.as_deref(),
            Some("<p>café</p>")
        );
    }

    #[test]
    fn an_html_string8_body_decodes_through_each_codepage_mode() {
        let html = b"<p>caf\xe9</p>";
        let expected = "<p>café</p>";

        // An explicit internet codepage wins over a differing message one.
        let internet = MsgBuilder::new()
            .integer(PID_TAG_INTERNET_CODEPAGE, 1252)
            .integer(PID_TAG_MESSAGE_CODEPAGE, 65001)
            .string8(PID_TAG_HTML, html)
            .build();
        assert_eq!(parse(&internet).unwrap().body, Body::Html(expected.into()));
        assert_eq!(
            structure(&internet).unwrap().body_html.as_deref(),
            Some(expected)
        );

        // The message codepage is next.
        let message = MsgBuilder::new()
            .integer(PID_TAG_MESSAGE_CODEPAGE, 1252)
            .string8(PID_TAG_HTML, html)
            .build();
        assert_eq!(parse(&message).unwrap().body, Body::Html(expected.into()));
        assert_eq!(
            structure(&message).unwrap().body_html.as_deref(),
            Some(expected)
        );

        // With neither codepage, every HTML sniffing tier applies in both
        // lanes: meta prescan, valid UTF-8, BOM, and legacy-byte detection.
        for (bytes, expected) in [
            (
                &b"<meta charset=windows-1252><p>caf\xe9</p>"[..],
                "<meta charset=windows-1252><p>café</p>",
            ),
            (&b"<p>caf\xc3\xa9</p>"[..], "<p>café</p>"),
            (
                &b"\xef\xbb\xbf<meta charset=windows-1252><p>caf\xc3\xa9</p>"[..],
                "<meta charset=windows-1252><p>café</p>",
            ),
            (&b"<p>caf\xe9</p>"[..], "<p>café</p>"),
        ] {
            let sniffed = MsgBuilder::new().string8(PID_TAG_HTML, bytes).build();
            assert_eq!(parse(&sniffed).unwrap().body, Body::Html(expected.into()));
            let parsed = structure(&sniffed).unwrap();
            assert_eq!(parsed.body_html.as_deref(), Some(expected));
            assert!(parsed.unreadable_parts.is_empty());
        }

        // An unassigned explicit codepage decodes as Windows-1252 and is
        // noted once.
        let unassigned = MsgBuilder::new()
            .integer(PID_TAG_MESSAGE_CODEPAGE, 0xDEAD)
            .string8(PID_TAG_HTML, html)
            .build();
        assert_eq!(
            parse(&unassigned).unwrap().body,
            Body::Html(expected.into())
        );
        let parsed = structure(&unassigned).unwrap();
        assert_eq!(parsed.body_html.as_deref(), Some(expected));
        assert_eq!(
            parsed.unreadable_parts,
            vec!["codepage 57005 is unassigned; text decoded as windows-1252".to_string()]
        );
    }

    #[test]
    fn html_bodies_over_their_stream_ceiling_are_refused_under_every_spelling() {
        for typ in HTML_SPELLINGS {
            let mut builder = MsgBuilder::new();
            match *typ {
                PT_BINARY => {
                    builder.binary(PID_TAG_HTML, b"<p>binary</p>");
                }
                PT_STRING => {
                    builder.string(PID_TAG_HTML, "<p>unicode</p>");
                }
                _ => {
                    builder.string8(PID_TAG_HTML, b"<p>string8</p>");
                }
            }
            let mut bytes = builder.build();
            let name = substg_stream_name(PID_TAG_HTML, *typ);
            assert!(
                patch_stream_declared_size(&mut bytes, &name, (MAX_BODY_STREAM_BYTES + 1) as u64,),
                "the fixture carries the {name} stream"
            );
            for (lane, result) in [
                ("parse", parse(&bytes).map(|_| ())),
                ("structure", structure(&bytes).map(|_| ())),
            ] {
                match result {
                    Err(MsgError::StreamTooLarge { ceiling, .. }) => {
                        assert_eq!(ceiling, MAX_BODY_STREAM_BYTES, "{lane} {typ:#06X}")
                    }
                    other => panic!("{lane} {typ:#06X}: expected StreamTooLarge, got {other:?}"),
                }
            }
        }

        // A resource refusal outranks a valid lower spelling: an
        // over-ceiling binary value is not skipped for a readable Unicode
        // one.
        let mut bytes = MsgBuilder::new()
            .binary(PID_TAG_HTML, b"<p>binary</p>")
            .string(PID_TAG_HTML, "<p>unicode</p>")
            .build();
        let name = substg_stream_name(PID_TAG_HTML, PT_BINARY);
        assert!(patch_stream_declared_size(
            &mut bytes,
            &name,
            (MAX_BODY_STREAM_BYTES + 1) as u64,
        ));
        assert!(matches!(
            parse(&bytes),
            Err(MsgError::StreamTooLarge { .. })
        ));
        assert!(matches!(
            structure(&bytes),
            Err(MsgError::StreamTooLarge { .. })
        ));
    }

    #[test]
    fn html_body_resource_failures_propagate_in_both_lane_modes() {
        let bytes = MsgBuilder::new()
            .string(PID_TAG_HTML, "<p>unicode</p>")
            .build();
        for reporting_losses in [false, true] {
            let mut reader = if reporting_losses {
                MessageReader::open_reporting_losses(&bytes).unwrap()
            } else {
                MessageReader::open(&bytes).unwrap()
            };
            let properties = reader
                .read_stream(PROPERTY_STREAM_NAME, MAX_PROPERTIES_STREAM_BYTES)
                .unwrap()
                .unwrap();
            let fields = Fields::root(Properties::parse_root(&properties).unwrap());
            reader.budget.remaining = 0;

            assert!(matches!(
                reader.html_body(&fields, None),
                Err(MsgError::ReadBudgetExceeded {
                    remaining: 0,
                    requested: 1,
                })
            ));
        }

        // A declared length whose chain cannot supply it is container
        // corruption, not an independent property loss to degrade.
        for typ in [PT_STRING, PT_STRING8] {
            let marker = b"HTML-STREAM-CONTENT-MARKER";
            let mut payload = marker.to_vec();
            payload.resize(8192, 0xAB);
            let mut bytes = MsgBuilder::new()
                .raw_entry(PID_TAG_HTML, typ, READABLE_WRITABLE, [0u8; 8])
                .raw_stream(&substg_stream_name(PID_TAG_HTML, typ), &payload)
                .build();
            assert!(sever_stream_chain(&mut bytes, marker));
            assert!(matches!(parse(&bytes), Err(MsgError::Container(_))));
            assert!(matches!(structure(&bytes), Err(MsgError::Container(_))));
        }
    }

    #[test]
    fn an_empty_html_body_still_selects_html_over_rtf_and_plain() {
        for typ in HTML_SPELLINGS {
            for value in [&b""[..], &b"\0"[..], &b"\0\0"[..]] {
                let mut builder = MsgBuilder::new();
                builder
                    .raw_entry(PID_TAG_HTML, *typ, READABLE_WRITABLE, [0u8; 8])
                    .raw_stream(&substg_stream_name(PID_TAG_HTML, *typ), value)
                    .binary(PID_TAG_RTF_COMPRESSED, MS_OXRTFCP_EXAMPLE_1)
                    .string(PID_TAG_BODY, "plain body");
                let bytes = builder.build();

                assert_eq!(
                    parse(&bytes).unwrap().body,
                    Body::Html(String::new()),
                    "{typ:#06X} {value:?}"
                );
                let parsed = structure(&bytes).unwrap();
                assert_eq!(
                    parsed.body_html.as_deref(),
                    Some(""),
                    "{typ:#06X} {value:?}"
                );
                assert_eq!(parsed.body_format, "html", "{typ:#06X} {value:?}");
                assert_eq!(parsed.body_text.as_deref(), Some("plain body"));
            }
        }
    }

    #[test]
    fn unreadable_recipient_type_records_unreadable_property_loss() {
        let mut recipient = MsgBuilder::object();
        recipient
            .raw_entry(PID_TAG_RECIPIENT_TYPE, PT_I4, 0x4, [0u8; 8])
            .string(PID_TAG_DISPLAY_NAME, "Hidden");
        let bytes = MsgBuilder::new().recipient(0, recipient).build();
        let parsed = structure(&bytes).unwrap();
        assert!(parsed.to.is_empty() && parsed.cc.is_empty() && parsed.bcc.is_empty());
        assert_eq!(
            parsed.unreadable_parts,
            vec!["property 0x0C15 is marked unreadable".to_string()]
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
    fn conversion_refuses_an_unreadable_codepage_instead_of_guessing() {
        let bytes = MsgBuilder::new()
            .raw_entry(PID_TAG_MESSAGE_CODEPAGE, PT_I4, 0x4, [0; 8])
            .string8(PID_TAG_BODY, b"caf\xe9")
            .build();

        let err = parse(&bytes).unwrap_err();

        assert!(matches!(err, MsgError::Corrupt(_)), "got {err:?}");
        assert!(err.to_string().contains("0x3FFD"), "{err}");
        assert!(err.to_string().contains("unreadable"), "{err}");
    }

    #[test]
    fn conversion_refuses_dates_it_cannot_read_or_represent() {
        let unreadable = MsgBuilder::new()
            .raw_entry(PID_TAG_CLIENT_SUBMIT_TIME, PT_TIME, 0x4, [0; 8])
            .build();
        let unrepresentable = MsgBuilder::new()
            .time(PID_TAG_CLIENT_SUBMIT_TIME, u64::MAX)
            .build();

        for (bytes, context) in [(unreadable, "0x0039"), (unrepresentable, "sent_at")] {
            let err = parse(&bytes).unwrap_err();
            assert!(matches!(err, MsgError::Corrupt(_)), "got {err:?}");
            assert!(err.to_string().contains(context), "{err}");
        }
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
    fn stream_reads_fail_closed_on_the_first_bound_that_cannot_hold() {
        // `read_stream`'s three refusals and their precedence: an
        // over-ceiling declaration is the format's own bomb whatever the
        // budget holds; a spent budget is the reader's own state (reporting
        // the one byte it would ask for); a declaration the remaining budget
        // cannot cover is refused naming the declared length, before any of
        // it is buffered.
        let text = "x".repeat(64);
        let bytes = MsgBuilder::new().string(PID_TAG_BODY, &text).build();
        let path = substg_stream_name(PID_TAG_BODY, PT_STRING);
        // A `PtypString` value is UTF-16LE plus its terminating NUL.
        let declared = (text.len() * 2 + 2) as u64;

        let mut reader = MessageReader::open(&bytes).expect("the fixture is a message");
        reader.budget = ReadBudget { remaining: 0 };
        assert!(
            matches!(
                reader.read_stream(&path, 8),
                Err(MsgError::StreamTooLarge {
                    declared: size,
                    ceiling: 8,
                    ..
                }) if size == declared
            ),
            "a stream over its own ceiling is refused regardless of the budget"
        );

        let mut reader = MessageReader::open(&bytes).expect("the fixture is a message");
        reader.budget = ReadBudget { remaining: 0 };
        assert!(
            matches!(
                reader.read_stream(&path, MAX_BODY_STREAM_BYTES),
                Err(MsgError::ReadBudgetExceeded {
                    remaining: 0,
                    requested: 1,
                })
            ),
            "a spent budget reports the one-byte read it would attempt"
        );

        let mut reader = MessageReader::open(&bytes).expect("the fixture is a message");
        reader.budget = ReadBudget { remaining: 4 };
        assert!(
            matches!(
                reader.read_stream(&path, MAX_BODY_STREAM_BYTES),
                Err(MsgError::ReadBudgetExceeded {
                    remaining: 4,
                    requested,
                }) if requested as u64 == declared
            ),
            "a declaration past the remaining budget names the declared length, not the \
             truncated read it would have produced"
        );
        assert_eq!(
            reader.budget.remaining, 4,
            "the refused read charges nothing"
        );

        let mut reader = MessageReader::open(&bytes).expect("the fixture is a message");
        reader.budget = ReadBudget {
            remaining: declared as usize,
        };
        let body = reader
            .read_stream(&path, MAX_BODY_STREAM_BYTES)
            .expect("a budget that covers the declaration reads it")
            .expect("the stream is present");
        assert_eq!(body.len() as u64, declared);
        assert_eq!(reader.budget.remaining, 0, "the read charges its bytes");
    }

    #[test]
    fn over_budget_stream_is_refused_before_its_contents_are_read() {
        // A severed data chain makes any attempted content read fail. The
        // declared length still cannot fit the remaining budget, so that
        // refusal must win before the reader touches the broken chain.
        let marker = b"BODY-STREAM-CONTENT-MARKER";
        let mut payload = marker.to_vec();
        payload.resize(8192, 0xAB);
        let mut bytes = MsgBuilder::new().binary(PID_TAG_HTML, &payload).build();
        assert!(sever_stream_chain(&mut bytes, marker));
        let path = substg_stream_name(PID_TAG_HTML, PT_BINARY);
        let mut reader = MessageReader::open(&bytes).expect("the directory itself is readable");
        reader.budget = ReadBudget { remaining: 4 };

        assert!(
            matches!(
                reader.read_stream(&path, MAX_BODY_STREAM_BYTES),
                Err(MsgError::ReadBudgetExceeded {
                    remaining: 4,
                    requested,
                }) if requested == payload.len()
            ),
            "the over-budget declaration must be refused without reading its contents"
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
        let name = substg_stream_name(PID_TAG_BODY, PT_STRING);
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

    // --- the structure surface ------------------------------------------

    /// One recipient's property table.
    fn recipient_table(kind: u32, name: &str, address_type: &str, address: &str) -> MsgBuilder {
        let mut table = MsgBuilder::object();
        table
            .integer(PID_TAG_RECIPIENT_TYPE, kind)
            .string(PID_TAG_DISPLAY_NAME, name)
            .string(PID_TAG_ADDRESS_TYPE, address_type)
            .string(PID_TAG_EMAIL_ADDRESS, address);
        table
    }

    #[test]
    fn a_message_structure_reports_every_root_property() {
        let bytes = MsgBuilder::new()
            .string(PID_TAG_SUBJECT, "Quarterly & <numbers>")
            .string(PID_TAG_MESSAGE_CLASS, "IPM.Note")
            .string(PID_TAG_INTERNET_MESSAGE_ID, "<id@example.com>")
            .string(PID_TAG_IN_REPLY_TO_ID, "<parent@example.com>")
            .time(PID_TAG_CLIENT_SUBMIT_TIME, 134_411_343_950_000_000)
            .time(PID_TAG_MESSAGE_DELIVERY_TIME, 134_411_344_000_000_000)
            .string(PID_TAG_SENT_REPRESENTING_NAME, "Alice & Bob")
            .string(PID_TAG_SENT_REPRESENTING_SMTP_ADDRESS, "alice@example.com")
            .string(PID_TAG_BODY, "Hello, world.")
            .build();
        let structure = structure(&bytes).expect("a well-formed message has a structure");
        assert_eq!(
            structure.sender,
            Some(MsgPerson {
                name: Some("Alice & Bob".into()),
                address: Some("alice@example.com".into()),
                address_type: Some("SMTP".into()),
            })
        );
        assert_eq!(structure.subject.as_deref(), Some("Quarterly & <numbers>"));
        assert_eq!(structure.message_class.as_deref(), Some("IPM.Note"));
        assert_eq!(structure.message_id.as_deref(), Some("<id@example.com>"));
        assert_eq!(
            structure.in_reply_to.as_deref(),
            Some("<parent@example.com>")
        );
        assert_eq!(structure.sent_at.as_deref(), Some("2026-12-07T16:26:35Z"));
        assert_eq!(
            structure.received_at.as_deref(),
            Some("2026-12-07T16:26:40Z")
        );
        assert_eq!(structure.body_format, "plain");
        assert_eq!(structure.body_text.as_deref(), Some("Hello, world."));
        assert_eq!(structure.body_html, None);
        assert!(!structure.has_rtf);
        assert!(structure.attachments.is_empty());
        assert!(structure.to.is_empty() && structure.cc.is_empty() && structure.bcc.is_empty());
        assert!(
            structure.unreadable_parts.is_empty(),
            "{:?}",
            structure.unreadable_parts
        );
        assert!(!structure.entries_truncated);
    }

    #[test]
    fn recipients_partition_by_recipient_type_with_their_address_types() {
        let bytes = MsgBuilder::new()
            .string(PID_TAG_BODY, "body")
            .recipient(
                0,
                recipient_table(RECIPIENT_TYPE_TO, "Bob", "SMTP", "bob@example.com"),
            )
            // An X.500 DN: the email property carries the DN and its own
            // address type is preserved rather than normalized.
            .recipient(
                1,
                recipient_table(
                    RECIPIENT_TYPE_CC,
                    "Carol",
                    "EX",
                    "/o=Contoso/ou=People/cn=Carol",
                ),
            )
            .recipient(
                2,
                recipient_table(RECIPIENT_TYPE_BCC, "Dave", "SMTP", "dave@example.com"),
            )
            .build();
        let structure = structure(&bytes).unwrap();
        assert_eq!(
            structure.to,
            vec![MsgPerson {
                name: Some("Bob".into()),
                address: Some("bob@example.com".into()),
                address_type: Some("SMTP".into()),
            }]
        );
        assert_eq!(
            structure.cc,
            vec![MsgPerson {
                name: Some("Carol".into()),
                address: Some("/o=Contoso/ou=People/cn=Carol".into()),
                address_type: Some("EX".into()),
            }]
        );
        assert_eq!(structure.bcc.len(), 1);
        assert_eq!(
            structure.bcc[0].address.as_deref(),
            Some("dave@example.com")
        );
    }

    #[test]
    fn the_smtp_property_wins_over_an_x500_recipient_address() {
        let mut table = MsgBuilder::object();
        table
            .integer(PID_TAG_RECIPIENT_TYPE, RECIPIENT_TYPE_TO)
            .string(PID_TAG_DISPLAY_NAME, "Bob")
            .string(PID_TAG_ADDRESS_TYPE, "EX")
            .string(PID_TAG_EMAIL_ADDRESS, "/o=Contoso/cn=Bob")
            .string(PID_TAG_SMTP_ADDRESS, "bob@example.com");
        let bytes = MsgBuilder::new().recipient(0, table).build();
        let (person,) = {
            let structure = structure(&bytes).unwrap();
            (structure.to.into_iter().next().unwrap(),)
        };
        assert_eq!(person.address.as_deref(), Some("bob@example.com"));
        assert_eq!(person.address_type.as_deref(), Some("SMTP"));
    }

    #[test]
    fn a_recipient_without_a_usable_type_is_reported_rather_than_guessed() {
        let mut untyped = MsgBuilder::object();
        untyped.string(PID_TAG_DISPLAY_NAME, "Nobody");
        let mut unknown = MsgBuilder::object();
        unknown
            .integer(PID_TAG_RECIPIENT_TYPE, 7)
            .string(PID_TAG_DISPLAY_NAME, "Somebody");
        let bytes = MsgBuilder::new()
            .recipient(0, untyped)
            .recipient(1, unknown)
            .recipient(
                2,
                recipient_table(RECIPIENT_TYPE_TO, "Bob", "SMTP", "bob@e"),
            )
            .build();
        let structure = structure(&bytes).unwrap();
        assert_eq!(structure.to.len(), 1, "only the typed recipient lands");
        assert!(structure.cc.is_empty() && structure.bcc.is_empty());
        assert_eq!(
            structure.unreadable_parts,
            vec![
                "recipient 0 has no usable recipient type".to_string(),
                "recipient 1 has no usable recipient type".to_string(),
            ]
        );
        assert!(!structure.entries_truncated, "a loss is not a truncation");
    }

    #[test]
    fn the_submission_and_delivery_times_stay_distinct() {
        let bytes = MsgBuilder::new()
            .time(PID_TAG_CLIENT_SUBMIT_TIME, 134_411_343_950_000_000)
            .time(PID_TAG_MESSAGE_DELIVERY_TIME, 134_411_344_000_000_000)
            .build();
        let submission = structure(&bytes).unwrap();
        assert_eq!(submission.sent_at.as_deref(), Some("2026-12-07T16:26:35Z"));
        assert_eq!(
            submission.received_at.as_deref(),
            Some("2026-12-07T16:26:40Z")
        );

        // An unrepresentable FILETIME loses only its own field.
        let bytes = MsgBuilder::new()
            .time(PID_TAG_CLIENT_SUBMIT_TIME, 134_411_343_950_000_000)
            .time(PID_TAG_MESSAGE_DELIVERY_TIME, u64::MAX)
            .build();
        let undelivered = structure(&bytes).unwrap();
        assert_eq!(undelivered.sent_at.as_deref(), Some("2026-12-07T16:26:35Z"));
        assert_eq!(undelivered.received_at, None);
        assert_eq!(
            undelivered.unreadable_parts,
            vec!["received_at is outside the representable range".to_string()]
        );
    }

    #[test]
    fn the_raw_body_parts_are_reported_without_conversion() {
        // Both parts present: the format names the one conversion renders,
        // and each part is reported as the message carries it.
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_HTML, b"<p>caf\xe9</p>")
            .integer(PID_TAG_INTERNET_CODEPAGE, 1252)
            .string(PID_TAG_BODY, "plain body")
            .build();
        let both = structure(&bytes).unwrap();
        assert_eq!(both.body_format, "html");
        assert_eq!(both.body_html.as_deref(), Some("<p>café</p>"));
        assert_eq!(both.body_text.as_deref(), Some("plain body"));
        assert!(!both.has_rtf);

        // An HTML-in-RTF message (the \fromhtml1 shape): no PR_HTML stream,
        // an RTF body present, and the payload says exactly that.
        let bytes = MsgBuilder::new()
            .binary(PID_TAG_RTF_COMPRESSED, MS_OXRTFCP_EXAMPLE_1)
            .string(PID_TAG_BODY, "plain body")
            .build();
        let html_in_rtf = structure(&bytes).unwrap();
        assert_eq!(html_in_rtf.body_format, "rtf");
        assert_eq!(html_in_rtf.body_html, None);
        assert!(html_in_rtf.has_rtf);
        assert_eq!(html_in_rtf.body_text.as_deref(), Some("plain body"));

        // No body part at all.
        let bodiless = structure(&MsgBuilder::new().build()).unwrap();
        assert_eq!(bodiless.body_format, "none");
        assert_eq!(bodiless.body_text, None);
        assert_eq!(bodiless.body_html, None);
        assert!(!bodiless.has_rtf);

        // Presence and content are distinct: an explicitly empty plain body
        // is still the raw PR_BODY part, not an absent body.
        let empty = structure(&MsgBuilder::new().string(PID_TAG_BODY, "").build()).unwrap();
        assert_eq!(empty.body_format, "plain");
        assert_eq!(empty.body_text.as_deref(), Some(""));
    }

    #[test]
    fn attachment_metadata_is_reported_without_reading_the_payload() {
        let marker = b"ATTACHMENT-PAYLOAD-MARKER";
        let mut payload = marker.to_vec();
        payload.resize(8192, 0xAB);
        let mut by_value = MsgBuilder::object();
        by_value
            .integer(PID_TAG_ATTACHMENT_METHOD, 1)
            .string(PID_TAG_ATTACH_SHORT_FILENAME, "SHORT.TXT")
            .string(PID_TAG_ATTACH_LONG_FILENAME, "report.txt")
            .string(PID_TAG_ATTACH_MIME_TAG, "text/plain")
            .string(PID_TAG_ATTACH_CONTENT_ID, "part-1")
            .binary(PID_TAG_ATTACH_DATA_BINARY, &payload);
        // A depth-0 embedded message: `PidTagAttachDataObject` is a real
        // nested message container, reported as metadata only and never
        // walked (its own subject must not surface on the outer payload).
        let mut forwarded = MsgBuilder::embedded();
        forwarded
            .string(PID_TAG_SUBJECT, "forwarded subject")
            .string(PID_TAG_BODY, "forwarded body");
        let mut embedded = MsgBuilder::object();
        embedded
            .integer(PID_TAG_ATTACHMENT_METHOD, 5)
            .string(PID_TAG_ATTACH_LONG_FILENAME, "forwarded.msg")
            .raw_entry(
                PID_TAG_ATTACH_DATA_OBJECT,
                PT_OBJECT,
                READABLE_WRITABLE,
                // A storage-valued object reports Size 0xFFFFFFFF and
                // Reserved 1 ([MS-OXMSG] 2.4.2.2).
                [0xFF, 0xFF, 0xFF, 0xFF, 0x01, 0x00, 0x00, 0x00],
            )
            .storage("__substg1.0_3701000D", forwarded);
        let mut bytes = MsgBuilder::new()
            .attachment(10, by_value)
            .attachment(2, embedded)
            .build();
        assert!(
            sever_stream_chain(&mut bytes, marker),
            "the payload chain is severed"
        );
        let structure = structure(&bytes).expect("the payload is never read");
        assert_eq!(structure.attachments.len(), 2);
        // The message's own numbering, not the directory's order.
        assert_eq!(structure.attachments[0].index, 2);
        assert_eq!(structure.attachments[1].index, 10);
        assert_eq!(
            structure.subject, None,
            "the embedded message's own properties are not walked"
        );
        let embedded = &structure.attachments[0];
        assert_eq!(embedded.method, "embedded_msg");
        assert_eq!(embedded.filename.as_deref(), Some("forwarded.msg"));
        assert_eq!(embedded.size_bytes, None, "a storage has no stream size");
        assert!(!embedded.is_inline);
        let attached = &structure.attachments[1];
        assert_eq!(attached.method, "by_value");
        assert_eq!(attached.filename.as_deref(), Some("report.txt"));
        assert_eq!(attached.mime_type.as_deref(), Some("text/plain"));
        assert_eq!(attached.content_id.as_deref(), Some("part-1"));
        assert!(attached.is_inline);
        assert_eq!(attached.size_bytes, Some(payload.len() as u64));
        assert!(structure.unreadable_parts.is_empty());
    }

    #[test]
    fn reference_attachment_methods_share_the_reference_classification() {
        // MS-OXMSG's by-reference, by-reference-resolve, and
        // by-reference-only methods all keep their payload outside the
        // container; none is an unknown attachment kind.
        for method in 2..=4 {
            let mut table = MsgBuilder::object();
            table.integer(PID_TAG_ATTACHMENT_METHOD, method);
            let bytes = MsgBuilder::new().attachment(0, table).build();
            let structure = structure(&bytes).unwrap();
            assert_eq!(structure.attachments[0].method, "reference", "{method}");
            assert_eq!(structure.attachments[0].size_bytes, None, "{method}");
        }
    }

    #[test]
    fn unreadable_scalar_properties_are_reported_while_their_fields_degrade() {
        let ticks = 134_411_343_950_000_000u64.to_le_bytes();
        let mut attachment = MsgBuilder::object();
        attachment.raw_entry(PID_TAG_ATTACHMENT_METHOD, PT_I4, 0x4, [0; 8]);
        let bytes = MsgBuilder::new()
            .raw_entry(PID_TAG_MESSAGE_CODEPAGE, PT_I4, 0x4, [0; 8])
            .raw_entry(PID_TAG_CLIENT_SUBMIT_TIME, PT_TIME, 0x4, ticks)
            .string8(PID_TAG_BODY, b"caf\xe9")
            .attachment(0, attachment)
            .build();

        let structure = structure(&bytes).unwrap();

        assert_eq!(structure.body_text.as_deref(), Some("café"));
        assert_eq!(structure.sent_at, None);
        assert_eq!(structure.attachments[0].method, "other");
        assert_eq!(
            structure.unreadable_parts,
            vec![
                "property 0x3FFD is marked unreadable".to_string(),
                "property 0x0039 is marked unreadable".to_string(),
                "property 0x3705 is marked unreadable".to_string(),
            ]
        );
    }

    #[test]
    fn missing_sub_storage_values_do_not_echo_container_names() {
        let mut recipient = MsgBuilder::object();
        recipient
            .integer(PID_TAG_RECIPIENT_TYPE, RECIPIENT_TYPE_TO)
            .raw_entry(PID_TAG_DISPLAY_NAME, PT_STRING, READABLE_WRITABLE, [0; 8]);
        let bytes = MsgBuilder::new()
            .storage("__recip_version1.0_#SECRET", recipient)
            .build();

        let structure = structure(&bytes).unwrap();

        assert_eq!(
            structure.unreadable_parts,
            vec!["property 0x3001 has no value stream".to_string()]
        );
    }

    #[test]
    fn a_malformed_attachment_property_table_fails_closed() {
        let mut attachment = MsgBuilder::object();
        attachment
            .without_property_stream()
            .raw_stream(PROPERTY_STREAM_NAME, &[0; OBJECT_PROPERTY_HEADER_LEN + 1]);
        let bytes = MsgBuilder::new().attachment(0, attachment).build();

        let err = structure(&bytes).unwrap_err();

        assert!(matches!(err, MsgError::CorruptProperties(_)), "got {err:?}");
        assert!(err.to_string().contains("partial entry"), "{err}");
    }

    #[test]
    fn a_stripped_attachment_payload_is_reported_as_a_loss() {
        // The DLP-stripped shape: metadata intact, payload removed.
        let mut table = MsgBuilder::object();
        table
            .integer(PID_TAG_ATTACHMENT_METHOD, 1)
            .string(PID_TAG_ATTACH_LONG_FILENAME, "stripped.txt");
        let bytes = MsgBuilder::new().attachment(0, table).build();
        let structure = structure(&bytes).unwrap();
        assert_eq!(structure.attachments.len(), 1);
        assert_eq!(structure.attachments[0].size_bytes, None);
        assert_eq!(
            structure.unreadable_parts,
            vec!["attachment 0 payload stream is missing".to_string()]
        );
    }

    #[test]
    fn the_unreadable_parts_list_is_capped_and_marks_the_truncation() {
        let mut builder = MsgBuilder::new();
        for index in 0..(MAX_UNREADABLE_PARTS as u32 + 4) {
            let mut table = MsgBuilder::object();
            table.string(PID_TAG_DISPLAY_NAME, "nameless");
            builder.recipient(index, table);
        }
        let structure = structure(&builder.build()).unwrap();
        assert_eq!(structure.unreadable_parts.len(), MAX_UNREADABLE_PARTS);
        assert!(structure.entries_truncated, "the cap is on record");
        assert_eq!(
            structure.unreadable_parts[MAX_UNREADABLE_PARTS - 1],
            format!(
                "recipient {} has no usable recipient type",
                MAX_UNREADABLE_PARTS - 1
            )
        );
    }

    #[test]
    fn a_declared_collection_count_over_the_cap_truncates_instead_of_refusing() {
        // Conversion refuses these messages (its entry caps fail closed); the
        // structure lane reports the truncation and keeps the metadata it
        // can trust. The declared count binds even when the storages are
        // fewer: the message claims more than it carries.
        for (recipients, attachments, expected_loss) in [
            (
                MAX_RECIPIENT_COUNT + 1,
                0,
                format!(
                    "declared {} recipients but found 0 recipient storages",
                    MAX_RECIPIENT_COUNT + 1
                ),
            ),
            (
                0,
                MAX_ATTACHMENT_COUNT + 1,
                format!(
                    "declared {} attachments but found 0 attachment storages",
                    MAX_ATTACHMENT_COUNT + 1
                ),
            ),
        ] {
            let bytes = MsgBuilder::new()
                .declared_counts(recipients, attachments)
                .string(PID_TAG_SUBJECT, "over-cap")
                .build();
            assert!(parse(&bytes).is_err(), "conversion fails closed");
            let structure = structure(&bytes).unwrap();
            assert_eq!(structure.subject.as_deref(), Some("over-cap"));
            assert!(structure.to.is_empty());
            assert!(structure.attachments.is_empty());
            assert!(structure.entries_truncated, "{recipients}/{attachments}");
            assert_eq!(structure.unreadable_parts, vec![expected_loss]);
        }

        // At the cap the counters are inclusive and nothing is truncated,
        // while missing sub-storages are still reported as losses.
        let bytes = MsgBuilder::new()
            .declared_counts(MAX_RECIPIENT_COUNT, MAX_ATTACHMENT_COUNT)
            .build();
        let at_cap = structure(&bytes).unwrap();
        assert!(!at_cap.entries_truncated);
        assert_eq!(
            at_cap.unreadable_parts,
            vec![
                format!("declared {MAX_RECIPIENT_COUNT} recipients but found 0 recipient storages"),
                format!(
                    "declared {MAX_ATTACHMENT_COUNT} attachments but found 0 attachment storages"
                ),
            ]
        );
    }

    #[test]
    fn non_storage_collection_entries_report_sanitized_loss() {
        let bytes = MsgBuilder::new()
            .raw_stream("__recip_version1.0_#00000000", b"not a storage")
            .raw_stream("__attach_version1.0_#00000000", b"also not a storage")
            .raw_stream("__attach_version1.0_#00000001", b"second stream")
            .build();
        let structure = structure(&bytes).unwrap();
        assert!(structure.to.is_empty() && structure.cc.is_empty() && structure.bcc.is_empty());
        assert!(structure.attachments.is_empty());
        assert!(!structure.entries_truncated);
        assert_eq!(
            structure.unreadable_parts,
            vec![
                "1 non-storage recipient root entry ignored".to_string(),
                "2 non-storage attachment root entries ignored".to_string(),
            ]
        );
    }

    #[test]
    fn declared_collection_counts_above_found_storages_report_loss() {
        let mut to = MsgBuilder::object();
        to.integer(PID_TAG_RECIPIENT_TYPE, RECIPIENT_TYPE_TO)
            .string(PID_TAG_DISPLAY_NAME, "Bob")
            .string(PID_TAG_SMTP_ADDRESS, "bob@example.com");
        let bytes = MsgBuilder::new()
            .declared_counts(2, 2)
            .recipient(0, to)
            .build();
        let structure = structure(&bytes).unwrap();
        assert_eq!(structure.to.len(), 1);
        assert!(structure.attachments.is_empty());
        assert!(!structure.entries_truncated);
        assert_eq!(
            structure.unreadable_parts,
            vec![
                "declared 2 recipients but found 1 recipient storage".to_string(),
                "declared 2 attachments but found 0 attachment storages".to_string(),
            ]
        );
    }

    #[test]
    fn a_sub_storage_without_a_property_table_reports_the_loss() {
        let mut table = MsgBuilder::object();
        table.without_property_stream();
        let bytes = MsgBuilder::new().attachment(3, table).build();
        let structure = structure(&bytes).unwrap();
        assert!(structure.attachments.is_empty());
        assert_eq!(
            structure.unreadable_parts,
            vec!["attachment 3 has no property table".to_string()]
        );
    }

    #[test]
    fn an_unassigned_codepage_is_reported_and_decoded_as_windows_1252() {
        let bytes = MsgBuilder::new()
            .integer(PID_TAG_MESSAGE_CODEPAGE, 0xDEAD)
            .string8(PID_TAG_BODY, b"caf\xe9")
            .build();
        let structure = structure(&bytes).unwrap();
        assert_eq!(structure.body_text.as_deref(), Some("café"));
        assert_eq!(
            structure.unreadable_parts,
            vec!["codepage 57005 is unassigned; text decoded as windows-1252".to_string()]
        );
        // Conversion still decodes the same message: the fallback is common
        // in the wild and a message must not stop converting over it.
        assert_eq!(parse(&bytes).unwrap().body, Body::Plain("café".into()));
    }

    #[test]
    fn a_property_loss_is_reported_while_the_rest_of_the_metadata_survives() {
        // PR_HTML exists but its value stream is missing: the loss is on
        // record and the plain body still comes through, unlike conversion
        // which refuses the unreadable selected body.
        let bytes = MsgBuilder::new()
            .raw_entry(PID_TAG_HTML, PT_BINARY, READABLE_WRITABLE, [0u8; 8])
            .string(PID_TAG_BODY, "plain body")
            .build();
        let structure = structure(&bytes).unwrap();
        assert_eq!(structure.body_format, "plain");
        assert_eq!(structure.body_text.as_deref(), Some("plain body"));
        assert_eq!(
            structure.unreadable_parts,
            vec![format!(
                "property {:#06X} has no value stream",
                PID_TAG_HTML
            )]
        );
        assert!(parse(&bytes).is_err(), "conversion fails closed");
    }

    #[test]
    fn resource_safety_failures_fail_the_structure_call() {
        // A stream that lies about its size: the structure lane must refuse,
        // never truncate past it.
        let mut bytes = MsgBuilder::new().build();
        assert!(patch_stream_declared_size(
            &mut bytes,
            "__properties_version1.0",
            u64::from(u32::MAX) * 2,
        ));
        let err = structure(&bytes).unwrap_err();
        assert!(
            matches!(err, MsgError::StreamTooLarge { .. }),
            "got {err:?}"
        );

        // The directory cap is the guarded open's shared refusal.
        let err = structure(&directory_chain_fixture(12_501)).unwrap_err();
        assert!(
            matches!(err, MsgError::DirectoryTooLarge { .. }),
            "got {err:?}"
        );

        // A non-message container has no structure at all.
        assert!(matches!(
            structure(&dir_without_a_property_table()),
            Err(MsgError::NotMsg)
        ));
    }

    /// A CFB container with no MAPI property table.
    fn dir_without_a_property_table() -> Vec<u8> {
        let mut compound: cfb::CompoundFile<Cursor<Vec<u8>>> =
            cfb::CompoundFile::create_with_version(cfb::Version::V3, Cursor::new(Vec::new()))
                .unwrap();
        compound
            .create_stream("WordDocument")
            .unwrap()
            .write_all(b"not a message")
            .unwrap();
        compound.into_inner().into_inner()
    }

    #[test]
    fn a_regular_fat_stream_reads_through_the_directory_index() {
        let text = "large body chunk ".repeat(600);
        let bytes = MsgBuilder::new()
            .string(PID_TAG_BODY, &text)
            .build_with_version(cfb::Version::V4);
        let body_stream_size = (text.len() * 2 + 2) as u64;
        assert!(body_stream_size > 4096);
        assert_eq!(parse(&bytes).unwrap().body, Body::Plain(text.clone()));
        let structure = structure(&bytes).unwrap();
        assert_eq!(structure.body_text.as_deref(), Some(text.as_str()));
        assert!(structure.unreadable_parts.is_empty());
    }

    #[test]
    fn a_missing_rtf_value_stream_is_a_loss_but_keeps_the_rtf_presence() {
        let bytes = MsgBuilder::new()
            .raw_entry(
                PID_TAG_RTF_COMPRESSED,
                PT_BINARY,
                READABLE_WRITABLE,
                [0u8; 8],
            )
            .build();
        let parsed = structure(&bytes).unwrap();
        assert!(parsed.has_rtf);
        assert_eq!(parsed.body_format, "rtf");
        assert_eq!(
            parsed.unreadable_parts,
            vec![format!(
                "property {:#06X} has no value stream",
                PID_TAG_RTF_COMPRESSED
            )]
        );
        assert!(parse(&bytes).is_err());
    }

    #[test]
    fn duplicate_case_folded_directory_names_fail_closed() {
        let mut bytes = directory_chain_fixture(1);
        let directory = CFB_HEADER_LEN * 2;
        write_directory_entry(&mut bytes[directory..], "Root Entry", 5, 1);
        write_directory_entry(
            &mut bytes[directory + 128..],
            "__attach_version1.0_#00000000",
            2,
            u32::MAX,
        );
        bytes[directory + 128 + 72..directory + 128 + 76].copy_from_slice(&2u32.to_le_bytes());
        write_directory_entry(
            &mut bytes[directory + 256..],
            "__ATTACH_VERSION1.0_#00000000",
            2,
            u32::MAX,
        );

        let err = structure(&bytes).unwrap_err();
        assert!(matches!(err, MsgError::Container(_)), "got {err:?}");
        assert!(err.to_string().contains("name ordering"), "{err}");
        assert!(matches!(parse(&bytes), Err(MsgError::Container(_))));
    }

    #[test]
    fn case_folded_property_stream_names_still_resolve() {
        let mut table = MsgBuilder::new();
        table
            .raw_entry(PID_TAG_SUBJECT, PT_STRING, READABLE_WRITABLE, [0u8; 8])
            .raw_stream(
                "__substg1.0_0037001f",
                &utf16le_stream("case-folded subject"),
            );
        let bytes = table.build();
        assert_eq!(
            parse(&bytes).unwrap().header.subject.as_deref(),
            Some("case-folded subject")
        );
        assert_eq!(
            structure(&bytes).unwrap().subject.as_deref(),
            Some("case-folded subject")
        );
    }

    #[test]
    fn cfb_distinct_unicode_names_are_not_duplicates() {
        // cfb's Unicode exception table keeps LATIN SMALL LETTER LAMBDA WITH
        // STROKE distinct from LATIN CAPITAL LETTER LAMBDA WITH STROKE. The
        // index must not replace that validation with Rust's ordinary uppercase mapping.
        let bytes = MsgBuilder::new()
            .raw_stream("ƛ", b"first")
            .raw_stream("Ƛ", b"second")
            .build();

        assert_eq!(parse(&bytes).unwrap().body, Body::None);
        assert_eq!(structure(&bytes).unwrap().body_format, "none");
    }

    #[test]
    fn version_three_stream_lengths_ignore_the_reserved_high_bits() {
        let mut bytes = MsgBuilder::new().string(PID_TAG_BODY, "v3 body").build();
        let name = substg_stream_name(PID_TAG_BODY, PT_STRING);
        let (_, declared) = stream_location(&bytes, &name).expect("the body stream is indexed");
        assert!(patch_stream_declared_size(
            &mut bytes,
            &name,
            declared | (0xDEAD_BEEFu64 << 32),
        ));

        assert_eq!(parse(&bytes).unwrap().body, Body::Plain("v3 body".into()));
        assert_eq!(
            structure(&bytes).unwrap().body_text.as_deref(),
            Some("v3 body")
        );
    }

    #[test]
    fn header_fat_entries_beyond_the_declared_count_remain_readable() {
        let text = "large regular stream ".repeat(8_000);
        let mut bytes = MsgBuilder::new().string(PID_TAG_BODY, &text).build();
        assert!(le32(&bytes, HEADER_NUM_FAT_SECTORS).unwrap() > 1);
        bytes[HEADER_NUM_FAT_SECTORS..HEADER_NUM_FAT_SECTORS + 4]
            .copy_from_slice(&1u32.to_le_bytes());

        assert_eq!(parse(&bytes).unwrap().body, Body::Plain(text.clone()));
        assert_eq!(
            structure(&bytes).unwrap().body_text.as_deref(),
            Some(text.as_str())
        );
    }

    #[test]
    fn difat_fat_entries_beyond_the_declared_count_remain_readable() {
        const PAYLOAD: &[u8] = &[0x5A; 4096];
        let declared_fat_sectors = HEADER_DIFAT_ENTRIES as u32 + 1;
        let mut bytes = directory_chain_fixture_with_gap(1, 14_000);
        assert!(
            le32(&bytes, HEADER_NUM_FAT_SECTORS).unwrap() > declared_fat_sectors,
            "the fixture has FAT entries beyond the declared count"
        );
        let fat_sectors = le32(&bytes, HEADER_NUM_FAT_SECTORS).unwrap();
        let difat_sectors = le32(&bytes, 72).unwrap();
        let directory = fat_sectors + difat_sectors;
        let mini_stream = directory + 1;
        let minifat = directory + 2;
        let last_body_sector = le32(&bytes, HEADER_FIRST_DIR_SECTOR).unwrap();
        let first_body_sector = last_body_sector - 7;
        assert!(
            first_body_sector as usize / 128 >= declared_fat_sectors as usize,
            "the body stream's FAT entries are beyond the declared count"
        );

        bytes[HEADER_NUM_FAT_SECTORS..HEADER_NUM_FAT_SECTORS + 4]
            .copy_from_slice(&declared_fat_sectors.to_le_bytes());
        bytes[HEADER_FIRST_DIR_SECTOR..HEADER_FIRST_DIR_SECTOR + 4]
            .copy_from_slice(&directory.to_le_bytes());
        bytes[HEADER_FIRST_MINIFAT_SECTOR..HEADER_FIRST_MINIFAT_SECTOR + 4]
            .copy_from_slice(&minifat.to_le_bytes());
        bytes[64..68].copy_from_slice(&1u32.to_le_bytes());
        for sector in [directory, mini_stream, minifat] {
            assert!(patch_fat_entry(&mut bytes, sector, CFB_END_OF_CHAIN));
        }

        let directory_at = CFB_HEADER_LEN * (directory as usize + 1);
        write_directory_entry(&mut bytes[directory_at..], "Root Entry", 5, 2);
        bytes[directory_at + 116..directory_at + 120].copy_from_slice(&mini_stream.to_le_bytes());
        bytes[directory_at + 120..directory_at + 128].copy_from_slice(&64u64.to_le_bytes());
        let properties_at = directory_at + 128;
        write_directory_entry(
            &mut bytes[properties_at..],
            PROPERTY_STREAM_NAME,
            2,
            u32::MAX,
        );
        bytes[properties_at + 116..properties_at + 120].copy_from_slice(&0u32.to_le_bytes());
        bytes[properties_at + 120..properties_at + 128].copy_from_slice(&48u64.to_le_bytes());
        let name = substg_stream_name(PID_TAG_HTML, PT_BINARY);
        let body_at = directory_at + 256;
        write_directory_entry(&mut bytes[body_at..], &name, 2, u32::MAX);
        bytes[body_at + 72..body_at + 76].copy_from_slice(&1u32.to_le_bytes());
        bytes[body_at + 116..body_at + 120].copy_from_slice(&first_body_sector.to_le_bytes());
        bytes[body_at + 120..body_at + 128].copy_from_slice(&(PAYLOAD.len() as u64).to_le_bytes());

        let mini_stream_at = CFB_HEADER_LEN * (mini_stream as usize + 1);
        bytes[mini_stream_at + 32..mini_stream_at + 36]
            .copy_from_slice(&property_tag(PID_TAG_HTML, PT_BINARY).to_le_bytes());
        bytes[mini_stream_at + 36..mini_stream_at + 40]
            .copy_from_slice(&READABLE_WRITABLE.to_le_bytes());
        bytes[mini_stream_at + 40..mini_stream_at + 44]
            .copy_from_slice(&(PAYLOAD.len() as u32).to_le_bytes());
        let minifat_at = CFB_HEADER_LEN * (minifat as usize + 1);
        bytes[minifat_at..minifat_at + CFB_HEADER_LEN].fill(0xFF);
        bytes[minifat_at..minifat_at + 4].copy_from_slice(&CFB_END_OF_CHAIN.to_le_bytes());
        for sector in first_body_sector..=last_body_sector {
            let next = if sector == last_body_sector {
                CFB_END_OF_CHAIN
            } else {
                sector + 1
            };
            let fat_at = CFB_HEADER_LEN * (sector as usize / 128 + 1) + (sector as usize % 128) * 4;
            bytes[fat_at..fat_at + 4].copy_from_slice(&next.to_le_bytes());
        }
        let body_at = CFB_HEADER_LEN * (first_body_sector as usize + 1);
        bytes[body_at..body_at + PAYLOAD.len()].copy_from_slice(PAYLOAD);

        assert_eq!(
            parse(&bytes).unwrap().body,
            Body::Html("Z".repeat(PAYLOAD.len()))
        );
    }

    #[test]
    fn stream_ceiling_precedes_mini_stream_chain_validation() {
        let mut bytes = MsgBuilder::new().string(PID_TAG_SUBJECT, "subject").build();
        assert!(patch_stream_declared_size(
            &mut bytes,
            PROPERTY_STREAM_NAME,
            MAX_PROPERTIES_STREAM_BYTES as u64 + 1,
        ));
        let first_directory = le32(&bytes, HEADER_FIRST_DIR_SECTOR).unwrap() as usize;
        let root = CFB_HEADER_LEN * (first_directory + 1);
        let out_of_range_sector = (bytes.len() / CFB_HEADER_LEN - 1) as u32;
        bytes[root + 116..root + 120].copy_from_slice(&out_of_range_sector.to_le_bytes());

        let err = parse(&bytes).unwrap_err();
        assert!(
            matches!(
                err,
                MsgError::StreamTooLarge {
                    ceiling: MAX_PROPERTIES_STREAM_BYTES,
                    ..
                }
            ),
            "the declared property ceiling must win over the unreadable mini stream: {err:?}"
        );
    }

    #[test]
    fn directory_index_builds_over_a_difat_backed_fat() {
        let mut bytes = directory_chain_fixture_with_gap(1, 14_000);
        assert!(
            le32(&bytes, HEADER_NUM_FAT_SECTORS).unwrap() > HEADER_DIFAT_ENTRIES as u32,
            "the fixture places its FAT beyond the header DIFAT window"
        );
        let first_directory = le32(&bytes, HEADER_FIRST_DIR_SECTOR).unwrap() as usize;
        let directory = CFB_HEADER_LEN * (first_directory + 1);
        write_directory_entry(&mut bytes[directory..], "Root Entry", 5, 1);
        write_directory_entry(&mut bytes[directory + 128..], "WordDocument", 2, u32::MAX);

        let index = super::cfb_directory::DirectoryIndex::build(&bytes)
            .expect("the DIFAT-backed container indexes");
        let entry = index
            .find_child(super::cfb_directory::ROOT, "WordDocument")
            .expect("the root stream is indexed");
        assert!(index.is_stream(entry));
        assert_eq!(index.stream_len(entry), Some(0));
        assert!(
            index
                .find_child(super::cfb_directory::ROOT, "Missing")
                .is_none()
        );
    }

    #[test]
    fn directory_index_enforces_the_directory_entry_cap() {
        let Err(err) =
            super::cfb_directory::DirectoryIndex::build(&directory_chain_fixture(12_501))
        else {
            panic!("an over-cap directory must be refused");
        };
        assert!(
            matches!(err, MsgError::DirectoryTooLarge { .. }),
            "got {err:?}"
        );
    }

    struct SpineEntry {
        name: String,
        obj_type: u8,
        stream: Option<Vec<u8>>,
        children: Vec<usize>,
        start_sector: u32,
        stream_len: u64,
    }

    fn push_spine_stream(entries: &mut Vec<SpineEntry>, name: String, data: Vec<u8>) -> usize {
        let id = entries.len();
        entries.push(SpineEntry {
            name,
            obj_type: 2,
            stream: Some(data),
            children: Vec::new(),
            start_sector: 0,
            stream_len: 0,
        });
        id
    }

    fn push_spine_storage(entries: &mut Vec<SpineEntry>, name: String) -> usize {
        let id = entries.len();
        entries.push(SpineEntry {
            name,
            obj_type: 1,
            stream: None,
            children: Vec::new(),
            start_sector: 0,
            stream_len: 0,
        });
        id
    }

    fn spine_property_table(header: &[u8], entries: &[(u32, u32, [u8; 8])]) -> Vec<u8> {
        let mut out = header.to_vec();
        for &(tag, flags, inline) in entries {
            out.extend_from_slice(&tag.to_le_bytes());
            out.extend_from_slice(&flags.to_le_bytes());
            out.extend_from_slice(&inline);
        }
        out
    }

    fn cfb_name_order(left: &str, right: &str) -> std::cmp::Ordering {
        left.len().cmp(&right.len()).then_with(|| {
            left.bytes()
                .map(|byte| byte.to_ascii_uppercase())
                .cmp(right.bytes().map(|byte| byte.to_ascii_uppercase()))
        })
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "fixture directory-entry writer mirrors the CFB directory entry layout"
    )]
    fn write_spine_dir_entry(
        slot: &mut [u8],
        name: &str,
        obj_type: u8,
        left: u32,
        right: u32,
        child: u32,
        start_sector: u32,
        stream_len: u64,
    ) {
        slot.fill(0);
        let units: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        assert!(units.len() * 2 <= 64, "fixture name is too long");
        for (index, unit) in units.iter().enumerate() {
            slot[index * 2..index * 2 + 2].copy_from_slice(&unit.to_le_bytes());
        }
        slot[64..66].copy_from_slice(&((units.len() * 2) as u16).to_le_bytes());
        slot[66] = obj_type;
        slot[67] = 1; // black
        slot[68..72].copy_from_slice(&left.to_le_bytes());
        slot[72..76].copy_from_slice(&right.to_le_bytes());
        slot[76..80].copy_from_slice(&child.to_le_bytes());
        slot[116..120].copy_from_slice(&start_sector.to_le_bytes());
        slot[120..128].copy_from_slice(&stream_len.to_le_bytes());
    }

    /// Build a valid CFB message whose root storage holds `recipients`
    /// recipient storages and `attachments` attachment storages, all linked
    /// as one right-leaning sibling spine over the present root/property/
    /// value streams. Every object carries present property and value streams
    /// so extraction exercises stream-read hits, not only absent-stream
    /// misses.
    fn unbalanced_spine_message(recipients: u32, attachments: u32) -> Vec<u8> {
        const NO_STREAM: u32 = u32::MAX;
        const FAT_SECTOR_ENTRY: u32 = 0xFFFF_FFFD;
        const ENTRIES_PER_DIR_SECTOR: usize = 4;
        const FAT_ENTRIES_PER_SECTOR: usize = 512 / 4;

        let mut entries = vec![SpineEntry {
            name: "Root Entry".into(),
            obj_type: 5,
            stream: None,
            children: Vec::new(),
            start_sector: 0,
            stream_len: 0,
        }];
        let mut root_children = Vec::new();

        let subject = utf16le_stream("spine subject");
        let body = utf16le_stream("spine body");
        let subject_id = push_spine_stream(
            &mut entries,
            substg_stream_name(PID_TAG_SUBJECT, PT_STRING),
            subject.clone(),
        );
        let body_id = push_spine_stream(
            &mut entries,
            substg_stream_name(PID_TAG_BODY, PT_STRING),
            body.clone(),
        );
        let root_table = spine_property_table(
            &root_property_header(recipients, attachments),
            &[
                (
                    property_tag(PID_TAG_SUBJECT, PT_STRING),
                    READABLE_WRITABLE,
                    variable_size(subject.len() as u32),
                ),
                (
                    property_tag(PID_TAG_BODY, PT_STRING),
                    READABLE_WRITABLE,
                    variable_size(body.len() as u32),
                ),
            ],
        );
        let root_properties_id =
            push_spine_stream(&mut entries, PROPERTY_STREAM_NAME.into(), root_table);
        root_children.extend([subject_id, body_id, root_properties_id]);

        for index in 0..recipients {
            let kind = if index % 2 == 0 {
                RECIPIENT_TYPE_TO
            } else {
                RECIPIENT_TYPE_CC
            };
            let display = utf16le_stream(&format!("recipient {index}"));
            let smtp = utf16le_stream(&format!("recipient{index}@example.com"));
            let storage = push_spine_storage(
                &mut entries,
                format!("{RECIPIENT_STORAGE_PREFIX}{index:08X}"),
            );
            let table = spine_property_table(
                &[0u8; OBJECT_PROPERTY_HEADER_LEN],
                &[
                    (
                        property_tag(PID_TAG_RECIPIENT_TYPE, PT_I4),
                        READABLE_WRITABLE,
                        inline_u32(kind),
                    ),
                    (
                        property_tag(PID_TAG_DISPLAY_NAME, PT_STRING),
                        READABLE_WRITABLE,
                        variable_size(display.len() as u32),
                    ),
                    (
                        property_tag(PID_TAG_SMTP_ADDRESS, PT_STRING),
                        READABLE_WRITABLE,
                        variable_size(smtp.len() as u32),
                    ),
                ],
            );
            entries[storage].children = vec![
                push_spine_stream(&mut entries, PROPERTY_STREAM_NAME.into(), table),
                push_spine_stream(
                    &mut entries,
                    substg_stream_name(PID_TAG_DISPLAY_NAME, PT_STRING),
                    display,
                ),
                push_spine_stream(
                    &mut entries,
                    substg_stream_name(PID_TAG_SMTP_ADDRESS, PT_STRING),
                    smtp,
                ),
            ];
            root_children.push(storage);
        }

        for index in 0..attachments {
            let filename = format!("file-{index:05}.bin");
            let mime = "application/octet-stream";
            let content_id = format!("cid-{index}");
            let payload = format!("payload-{index:05}");
            let filename_stream = utf16le_stream(&filename);
            let mime_stream = utf16le_stream(mime);
            let content_id_stream = utf16le_stream(&content_id);
            let storage = push_spine_storage(
                &mut entries,
                format!("{ATTACHMENT_STORAGE_PREFIX}{index:08X}"),
            );
            let table = spine_property_table(
                &[0u8; OBJECT_PROPERTY_HEADER_LEN],
                &[
                    (
                        property_tag(PID_TAG_ATTACHMENT_METHOD, PT_I4),
                        READABLE_WRITABLE,
                        inline_u32(1),
                    ),
                    (
                        property_tag(PID_TAG_ATTACH_MIME_TAG, PT_STRING),
                        READABLE_WRITABLE,
                        variable_size(mime_stream.len() as u32),
                    ),
                    (
                        property_tag(PID_TAG_ATTACH_CONTENT_ID, PT_STRING),
                        READABLE_WRITABLE,
                        variable_size(content_id_stream.len() as u32),
                    ),
                    (
                        property_tag(PID_TAG_ATTACH_LONG_FILENAME, PT_STRING),
                        READABLE_WRITABLE,
                        variable_size(filename_stream.len() as u32),
                    ),
                    (
                        property_tag(PID_TAG_ATTACH_DATA_BINARY, PT_BINARY),
                        READABLE_WRITABLE,
                        variable_size(payload.len() as u32),
                    ),
                ],
            );
            entries[storage].children = vec![
                push_spine_stream(&mut entries, PROPERTY_STREAM_NAME.into(), table),
                push_spine_stream(
                    &mut entries,
                    substg_stream_name(PID_TAG_ATTACH_MIME_TAG, PT_STRING),
                    mime_stream,
                ),
                push_spine_stream(
                    &mut entries,
                    substg_stream_name(PID_TAG_ATTACH_CONTENT_ID, PT_STRING),
                    content_id_stream,
                ),
                push_spine_stream(
                    &mut entries,
                    substg_stream_name(PID_TAG_ATTACH_LONG_FILENAME, PT_STRING),
                    filename_stream,
                ),
                push_spine_stream(
                    &mut entries,
                    substg_stream_name(PID_TAG_ATTACH_DATA_BINARY, PT_BINARY),
                    payload.into_bytes(),
                ),
            ];
            root_children.push(storage);
        }
        entries[0].children = root_children;

        let mut mini_stream = Vec::new();
        let mut minifat = Vec::new();
        for entry in &mut entries {
            let Some(data) = entry.stream.take() else {
                continue;
            };
            if data.is_empty() {
                entry.start_sector = CFB_END_OF_CHAIN;
                entry.stream_len = 0;
                continue;
            }
            let start = minifat.len();
            let mini_count = data.len().div_ceil(64);
            for step in 0..mini_count {
                minifat.push(if step + 1 == mini_count {
                    CFB_END_OF_CHAIN
                } else {
                    (start + step + 1) as u32
                });
            }
            let base_len = mini_stream.len();
            mini_stream.extend_from_slice(&data);
            mini_stream.resize(base_len + mini_count * 64, 0);
            entry.start_sector = start as u32;
            entry.stream_len = data.len() as u64;
        }

        let left = vec![NO_STREAM; entries.len()];
        let mut right = vec![NO_STREAM; entries.len()];
        let mut child = vec![NO_STREAM; entries.len()];
        for node in 0..entries.len() {
            let mut children = std::mem::take(&mut entries[node].children);
            children.sort_by(|&a, &b| cfb_name_order(&entries[a].name, &entries[b].name));
            for pair in children.windows(2) {
                right[pair[0]] = pair[1] as u32;
            }
            if let Some(&first) = children.first() {
                child[node] = first as u32;
            }
        }

        let dir_sectors = entries.len().div_ceil(ENTRIES_PER_DIR_SECTOR);
        let mini_sectors = mini_stream.len().div_ceil(512);
        let minifat_sectors = (minifat.len() * 4).div_ceil(512);
        assert!(mini_sectors > 0, "fixture streams fill the mini stream");
        let data_sectors = dir_sectors + mini_sectors + minifat_sectors;
        let mut fat_sectors = 1usize;
        loop {
            let needed = (fat_sectors + data_sectors).div_ceil(FAT_ENTRIES_PER_SECTOR);
            if needed == fat_sectors {
                break;
            }
            fat_sectors = needed;
        }
        assert!(
            fat_sectors <= HEADER_DIFAT_ENTRIES,
            "fixture fits in the header DIFAT"
        );
        let total_sectors = fat_sectors + data_sectors;
        let dir_start = fat_sectors;
        let mini_start = dir_start + dir_sectors;
        let minifat_start = mini_start + mini_sectors;
        let first_minifat = if minifat_sectors == 0 {
            CFB_END_OF_CHAIN
        } else {
            minifat_start as u32
        };
        entries[0].start_sector = mini_start as u32;
        entries[0].stream_len = (minifat.len() * 64) as u64;

        let mut fat = vec![CFB_FREE_SECTOR; fat_sectors * FAT_ENTRIES_PER_SECTOR];
        for slot in fat.iter_mut().take(fat_sectors) {
            *slot = FAT_SECTOR_ENTRY;
        }
        for (start, count) in [
            (dir_start, dir_sectors),
            (mini_start, mini_sectors),
            (minifat_start, minifat_sectors),
        ] {
            for index in 0..count {
                let sector = start + index;
                fat[sector] = if index + 1 == count {
                    CFB_END_OF_CHAIN
                } else {
                    (sector + 1) as u32
                };
            }
        }

        let mut out = vec![0u8; CFB_HEADER_LEN * (total_sectors + 1)];
        {
            let header = &mut out[..CFB_HEADER_LEN];
            header[..8].copy_from_slice(&CFB_MAGIC);
            header[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
            header[26..28].copy_from_slice(&3u16.to_le_bytes());
            header[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
            header[30..32].copy_from_slice(&9u16.to_le_bytes());
            header[32..34].copy_from_slice(&6u16.to_le_bytes());
            header[44..48].copy_from_slice(&(fat_sectors as u32).to_le_bytes());
            header[48..52].copy_from_slice(&(dir_start as u32).to_le_bytes());
            header[56..60].copy_from_slice(&0x1000u32.to_le_bytes());
            header[60..64].copy_from_slice(&first_minifat.to_le_bytes());
            header[64..68].copy_from_slice(&(minifat_sectors as u32).to_le_bytes());
            header[68..72].copy_from_slice(&CFB_END_OF_CHAIN.to_le_bytes());
            header[72..76].copy_from_slice(&0u32.to_le_bytes());
            for slot in 0..HEADER_DIFAT_ENTRIES {
                let value = if slot < fat_sectors {
                    slot as u32
                } else {
                    CFB_FREE_SECTOR
                };
                let at = HEADER_DIFAT + 4 * slot;
                header[at..at + 4].copy_from_slice(&value.to_le_bytes());
            }
        }
        for (index, entry) in fat.iter().enumerate() {
            let at = CFB_HEADER_LEN + index * 4;
            out[at..at + 4].copy_from_slice(&entry.to_le_bytes());
        }
        let dir_base = CFB_HEADER_LEN * (dir_start + 1);
        for (index, entry) in entries.iter().enumerate() {
            let slot = dir_base + index * 128;
            write_spine_dir_entry(
                &mut out[slot..slot + 128],
                &entry.name,
                entry.obj_type,
                left[index],
                right[index],
                child[index],
                entry.start_sector,
                entry.stream_len,
            );
        }
        let mini_base = CFB_HEADER_LEN * (mini_start + 1);
        out[mini_base..mini_base + mini_stream.len()].copy_from_slice(&mini_stream);
        let minifat_base = CFB_HEADER_LEN * (minifat_start + 1);
        for (index, entry) in minifat.iter().enumerate() {
            let at = minifat_base + index * 4;
            out[at..at + 4].copy_from_slice(&entry.to_le_bytes());
        }
        out
    }

    #[test]
    fn unbalanced_spine_resolves_present_streams_in_linear_lookup_work() {
        const RECIPIENTS: u32 = 1024;
        const ATTACHMENTS: u32 = 1024;
        let bytes = unbalanced_spine_message(RECIPIENTS, ATTACHMENTS);

        super::cfb_directory::reset_name_comparisons();
        let parsed = structure(&bytes).expect("the unbalanced message extracts");
        let comparisons = super::cfb_directory::name_comparisons();

        assert_eq!(parsed.subject.as_deref(), Some("spine subject"));
        assert_eq!(parsed.body_text.as_deref(), Some("spine body"));
        assert_eq!(parsed.body_format, "plain");
        assert_eq!(parsed.to.len() as u32, RECIPIENTS / 2);
        assert_eq!(parsed.cc.len() as u32, RECIPIENTS / 2);
        for (position, person) in parsed.to.iter().enumerate() {
            let index = (position * 2) as u32;
            assert_eq!(person.name, Some(format!("recipient {index}")));
            assert_eq!(
                person.address,
                Some(format!("recipient{index}@example.com"))
            );
            assert_eq!(person.address_type.as_deref(), Some("SMTP"));
        }
        for (position, person) in parsed.cc.iter().enumerate() {
            let index = (position * 2 + 1) as u32;
            assert_eq!(person.name, Some(format!("recipient {index}")));
            assert_eq!(
                person.address,
                Some(format!("recipient{index}@example.com"))
            );
            assert_eq!(person.address_type.as_deref(), Some("SMTP"));
        }
        assert_eq!(parsed.attachments.len() as u32, ATTACHMENTS);
        for (position, attachment) in parsed.attachments.iter().enumerate() {
            let index = position as u32;
            assert_eq!(attachment.index, index);
            assert_eq!(attachment.filename, Some(format!("file-{index:05}.bin")));
            assert_eq!(
                attachment.mime_type.as_deref(),
                Some("application/octet-stream")
            );
            assert_eq!(attachment.content_id, Some(format!("cid-{index}")));
            assert_eq!(attachment.method, "by_value");
            assert!(attachment.is_inline);
            assert_eq!(
                attachment.size_bytes,
                Some(format!("payload-{index:05}").len() as u64)
            );
        }
        assert!(parsed.unreadable_parts.is_empty());
        assert!(!parsed.entries_truncated);

        // Every present property/attachment stream hit is resolved through
        // the directory index. On this unbalanced spine, a per-object CFB
        // tree search or a linear name scan would do quadratic comparisons;
        // indexed lookups stay linear in the object count.
        let objects = (RECIPIENTS + ATTACHMENTS) as usize;
        assert!(
            comparisons >= objects * 2,
            "the index must resolve every object stream lookup, got {comparisons} comparisons"
        );
        assert!(
            comparisons <= objects * 32 + 4096,
            "indexed lookups grew superlinearly on the unbalanced spine: {comparisons} comparisons for {objects} objects"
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
