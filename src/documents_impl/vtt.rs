//! Native WebVTT and SubRip (SRT) transcript parsing: sniff signatures,
//! wire-format decoding, bounded structure extraction, and lazy conversion.
//!
//! Pure safe Rust, no DOM, no regexes, and no recursion. Line iteration
//! normalizes CRLF/CR without copying the input; decoding reuses
//! [`crate::encoding_impl::decode_replace`] and entity decoding reuses
//! [`crate::html_impl::unescape`]. Structure extraction charges the shared
//! [`StructureBudget`] while conversion renders directly from parsed cues,
//! bypassing `gfm_strip_impl::strip`.

use std::borrow::Cow;
use std::collections::HashSet;

use memchr::{memchr, memchr2};
use sha2::{Digest, Sha256};

use super::SNIFF_PREFIX_BYTES;
use super::budget::{
    Admission, DEFAULT_STRUCTURE_FIELD_CHARS, MAX_UNREADABLE_PARTS, StructureBudget, cap_field,
};
use super::types::{DocumentError, VttCue, VttStructure};

const MAX_NESTING_DEPTH: usize = 64;

// --- sniffing ---------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum Bom {
    Utf32Le,
    Utf32Be,
    Utf8,
    Utf16Le,
    Utf16Be,
    None,
}

fn detect_bom(bytes: &[u8]) -> (Bom, usize) {
    if bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) {
        (Bom::Utf32Le, 4)
    } else if bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF]) {
        (Bom::Utf32Be, 4)
    } else if bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        (Bom::Utf8, 3)
    } else if bytes.starts_with(&[0xFF, 0xFE]) {
        (Bom::Utf16Le, 2)
    } else if bytes.starts_with(&[0xFE, 0xFF]) {
        (Bom::Utf16Be, 2)
    } else {
        (Bom::None, 0)
    }
}

fn vtt_signature_bytes(bytes: &[u8]) -> bool {
    if !bytes.starts_with(b"WEBVTT") {
        return false;
    }
    match bytes.get(6) {
        None => true,
        Some(&b) => matches!(b, b' ' | b'\t' | b'\r' | b'\n'),
    }
}

fn vtt_signature_utf16(rest: &[u8], little: bool) -> bool {
    let complete_units = rest.len() / 2;
    let want = b"WEBVTT";
    if complete_units < want.len() {
        return false;
    }
    for (idx, &expected) in want.iter().enumerate() {
        let chunk = &rest[idx * 2..idx * 2 + 2];
        let unit = if little {
            u16::from_le_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], chunk[1]])
        };
        if unit != u16::from(expected) {
            return false;
        }
    }
    if complete_units == want.len() {
        return rest.len() == want.len() * 2;
    }
    let chunk = &rest[want.len() * 2..want.len() * 2 + 2];
    let unit = if little {
        u16::from_le_bytes([chunk[0], chunk[1]])
    } else {
        u16::from_be_bytes([chunk[0], chunk[1]])
    };
    matches!(unit, 0x20 | 0x09 | 0x0D | 0x0A)
}

fn vtt_signature_utf32(rest: &[u8], little: bool) -> bool {
    let complete_units = rest.len() / 4;
    let want = b"WEBVTT";
    if complete_units < want.len() {
        return false;
    }
    let unit_at = |idx: usize| {
        let chunk = &rest[idx * 4..idx * 4 + 4];
        if little {
            u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        } else {
            u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
        }
    };
    for (idx, &expected) in want.iter().enumerate() {
        if unit_at(idx) != u32::from(expected) {
            return false;
        }
    }
    if complete_units == want.len() {
        return rest.len() == want.len() * 4;
    }
    matches!(unit_at(want.len()), 0x20 | 0x09 | 0x0D | 0x0A)
}

/// The W3C WebVTT §6.1 signature probe over the bounded sniff prefix.
pub(super) fn looks_like_vtt(bytes: &[u8]) -> bool {
    let bytes = &bytes[..bytes.len().min(SNIFF_PREFIX_BYTES)];
    let (bom, len) = detect_bom(bytes);
    let rest = &bytes[len..];
    match bom {
        Bom::None | Bom::Utf8 => vtt_signature_bytes(rest),
        Bom::Utf16Le => vtt_signature_utf16(rest, true),
        Bom::Utf16Be => vtt_signature_utf16(rest, false),
        Bom::Utf32Le => vtt_signature_utf32(rest, true),
        Bom::Utf32Be => vtt_signature_utf32(rest, false),
    }
}

fn has_disallowed_c0(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .any(|&b| b < 0x20 && !matches!(b, 0x09 | 0x0A | 0x0D))
}

fn srt_scannable<'a>(bytes: &'a [u8]) -> Cow<'a, [u8]> {
    let (bom, len) = detect_bom(bytes);
    match bom {
        Bom::None => Cow::Borrowed(bytes),
        Bom::Utf8 => Cow::Borrowed(&bytes[len..]),
        Bom::Utf16Le | Bom::Utf16Be => {
            let rest = &bytes[len..];
            let complete = rest.len() & !1;
            let slice = &bytes[..len + complete];
            let decoded =
                crate::utf16_impl::decode_replace(slice, crate::utf16_impl::ByteOrder::Native).0;
            Cow::Owned(decoded.into_bytes())
        }
        Bom::Utf32Le | Bom::Utf32Be => {
            let rest = &bytes[len..];
            let complete = rest.len() & !3;
            let order = if bom == Bom::Utf32Le {
                crate::utf32_impl::ByteOrder::Little
            } else {
                crate::utf32_impl::ByteOrder::Big
            };
            let decoded = crate::utf32_impl::decode_replace(&rest[..complete], order, len);
            Cow::Owned(decoded.into_bytes())
        }
    }
}

#[derive(Clone, Copy)]
struct ByteLine<'a> {
    content: &'a [u8],
    terminated: bool,
}

#[derive(Clone, Copy)]
struct ByteLines<'a> {
    bytes: &'a [u8],
}

impl<'a> ByteLines<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    fn next(&mut self) -> Option<ByteLine<'a>> {
        if self.bytes.is_empty() {
            return None;
        }
        match memchr2(b'\r', b'\n', self.bytes) {
            Some(idx) => {
                let content = &self.bytes[..idx];
                let consume = if self.bytes[idx] == b'\r' && self.bytes.get(idx + 1) == Some(&b'\n')
                {
                    2
                } else {
                    1
                };
                self.bytes = &self.bytes[idx + consume..];
                Some(ByteLine {
                    content,
                    terminated: true,
                })
            }
            None => {
                let content = self.bytes;
                self.bytes = &[];
                Some(ByteLine {
                    content,
                    terminated: false,
                })
            }
        }
    }
}

fn is_ws_byte(b: u8) -> bool {
    b == b' ' || b == b'\t'
}

fn is_blank_bytes(bytes: &[u8]) -> bool {
    bytes.iter().all(|&b| is_ws_byte(b))
}

fn trim_ws_bytes(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|&b| !is_ws_byte(b))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|&b| !is_ws_byte(b))
        .map_or(start, |idx| idx + 1);
    &bytes[start..end]
}

fn is_index_line(line: &[u8]) -> bool {
    let trimmed = trim_ws_bytes(line);
    !trimmed.is_empty() && trimmed.iter().all(u8::is_ascii_digit)
}

fn is_index_prefix(line: &[u8]) -> bool {
    let mut idx = line
        .iter()
        .position(|&b| !is_ws_byte(b))
        .unwrap_or(line.len());
    let start = idx;
    while idx < line.len() && line[idx].is_ascii_digit() {
        idx += 1;
    }
    if idx == start {
        return false;
    }
    line[idx..].iter().all(|&b| is_ws_byte(b))
}

/// The SRT structural sniffer over the bounded prefix. When `truncated` is
/// true, more bytes exist past the 64 KiB prefix, so the Block-2 guard may
/// accept a partially visible compatible cue start.
pub(super) fn looks_like_srt(bytes: &[u8], truncated: bool) -> bool {
    let prefix = &bytes[..bytes.len().min(SNIFF_PREFIX_BYTES)];
    let view = srt_scannable(prefix);
    if has_disallowed_c0(&view) {
        return false;
    }
    let mut lines = ByteLines::new(&view);
    // Skip leading blank lines.
    let Some(index_line) = (loop {
        match lines.next() {
            Some(line) if is_blank_bytes(line.content) => continue,
            other => break other,
        }
    }) else {
        return false;
    };
    if !is_index_line(index_line.content) {
        return false;
    }
    let Some(timing_line) = lines.next() else {
        return false;
    };
    if !matches!(
        scan_timing_line(timing_line.content, TranscriptDialect::Srt, false),
        LineTiming::Complete { .. }
    ) {
        return false;
    }
    let mut has_payload = false;
    let mut terminated = false;
    while let Some(line) = lines.next() {
        if is_blank_bytes(line.content) {
            // An unterminated whitespace-only prefix tail may continue as a
            // payload line past the sniff window. It is a block boundary only
            // when its line ending is visible or the whole input ended here.
            terminated = line.terminated || !truncated;
            break;
        }
        has_payload = true;
    }
    if !has_payload {
        return false;
    }
    if !terminated {
        return !truncated;
    }
    let Some(block2) = (loop {
        match lines.next() {
            Some(line) if is_blank_bytes(line.content) => continue,
            other => break other,
        }
    }) else {
        return true;
    };
    if matches!(
        scan_timing_line(block2.content, TranscriptDialect::Srt, false),
        LineTiming::Complete { .. }
    ) {
        return true;
    }
    if !block2.terminated {
        if !truncated {
            return false;
        }
        return is_index_prefix(block2.content)
            || matches!(
                scan_timing_line(block2.content, TranscriptDialect::Srt, true),
                LineTiming::Complete { .. } | LineTiming::Incomplete
            );
    }
    if !is_index_line(block2.content) {
        return false;
    }
    match lines.next() {
        None => truncated,
        Some(second) => {
            if matches!(
                scan_timing_line(second.content, TranscriptDialect::Srt, false),
                LineTiming::Complete { .. }
            ) {
                return true;
            }
            truncated
                && !second.terminated
                && matches!(
                    scan_timing_line(second.content, TranscriptDialect::Srt, true),
                    LineTiming::Complete { .. } | LineTiming::Incomplete
                )
        }
    }
}

// --- timestamps and line timing ---------------------------------------

/// Transcript wire dialect handled by the native parser. Converted once at
/// the routing boundary from `Kind::Vtt`/`Kind::Srt` so internal parsing stays
/// exhaustive over the two supported dialects without a runtime catch-all.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum TranscriptDialect {
    Vtt,
    Srt,
}

#[derive(Clone, Copy)]
struct Timestamp {
    next: usize,
    ms: Option<u64>,
}

enum TimestampScan {
    Done(Timestamp),
    NeedMore,
    Invalid,
}

#[derive(Clone, Copy)]
enum LineTiming {
    Complete {
        start_ms: Option<u64>,
        end_ms: Option<u64>,
    },
    Incomplete,
    Invalid,
}

fn scan_digits_u64(bytes: &[u8], start: usize) -> (usize, u64, bool) {
    let mut pos = start;
    let mut value = 0u64;
    let mut overflow = false;
    while pos < bytes.len() && bytes[pos].is_ascii_digit() {
        let digit = u64::from(bytes[pos] - b'0');
        match value.checked_mul(10).and_then(|v| v.checked_add(digit)) {
            Some(next) => value = next,
            None => overflow = true,
        }
        pos += 1;
    }
    (pos, value, overflow)
}

fn scan_exact_digits(
    bytes: &[u8],
    start: usize,
    count: usize,
    allow_partial: bool,
) -> Result<(usize, u64), bool> {
    let mut value = 0u64;
    for offset in 0..count {
        let idx = start + offset;
        if idx >= bytes.len() {
            return Err(allow_partial);
        }
        let byte = bytes[idx];
        if !byte.is_ascii_digit() {
            return Err(false);
        }
        value = value * 10 + u64::from(byte - b'0');
    }
    Ok((start + count, value))
}

fn scan_timestamp(
    bytes: &[u8],
    start: usize,
    dialect: TranscriptDialect,
    allow_partial: bool,
) -> TimestampScan {
    let len = bytes.len();
    let (p1, first_val, first_overflow) = scan_digits_u64(bytes, start);
    let first_len = p1 - start;
    if first_len == 0 {
        return if allow_partial && p1 >= len {
            TimestampScan::NeedMore
        } else {
            TimestampScan::Invalid
        };
    }
    if p1 >= len {
        return if allow_partial {
            TimestampScan::NeedMore
        } else {
            TimestampScan::Invalid
        };
    }
    if bytes[p1] != b':' {
        return TimestampScan::Invalid;
    }
    if first_len < 2 {
        return TimestampScan::Invalid;
    }
    let p = p1 + 1;
    let (p2, second_val) = match scan_exact_digits(bytes, p, 2, allow_partial) {
        Ok(v) => v,
        Err(true) => return TimestampScan::NeedMore,
        Err(false) => return TimestampScan::Invalid,
    };
    if second_val > 59 {
        return TimestampScan::Invalid;
    }
    match dialect {
        TranscriptDialect::Vtt => {
            if p2 >= len {
                return if allow_partial {
                    TimestampScan::NeedMore
                } else {
                    TimestampScan::Invalid
                };
            }
            let (hours, minutes, seconds, overflow, p_ms) = match bytes[p2] {
                b':' => {
                    let (p3, third_val) = match scan_exact_digits(bytes, p2 + 1, 2, allow_partial) {
                        Ok(v) => v,
                        Err(true) => return TimestampScan::NeedMore,
                        Err(false) => return TimestampScan::Invalid,
                    };
                    if third_val > 59 {
                        return TimestampScan::Invalid;
                    }
                    if p3 >= len {
                        return if allow_partial {
                            TimestampScan::NeedMore
                        } else {
                            TimestampScan::Invalid
                        };
                    }
                    if bytes[p3] != b'.' {
                        return TimestampScan::Invalid;
                    }
                    (first_val, second_val, third_val, first_overflow, p3 + 1)
                }
                b'.' => {
                    if first_len != 2 || first_overflow || first_val > 59 {
                        return TimestampScan::Invalid;
                    }
                    (0, first_val, second_val, false, p2 + 1)
                }
                _ => return TimestampScan::Invalid,
            };
            let (p_out, millis) = match scan_exact_digits(bytes, p_ms, 3, allow_partial) {
                Ok(v) => v,
                Err(true) => return TimestampScan::NeedMore,
                Err(false) => return TimestampScan::Invalid,
            };
            let total = if overflow {
                None
            } else {
                hours
                    .checked_mul(3_600_000)
                    .and_then(|v| v.checked_add(minutes * 60_000))
                    .and_then(|v| v.checked_add(seconds * 1_000))
                    .and_then(|v| v.checked_add(millis))
            };
            TimestampScan::Done(Timestamp {
                next: p_out,
                ms: total,
            })
        }
        TranscriptDialect::Srt => {
            if p2 >= len {
                return if allow_partial {
                    TimestampScan::NeedMore
                } else {
                    TimestampScan::Invalid
                };
            }
            if bytes[p2] != b':' {
                return TimestampScan::Invalid;
            }
            let (p3, third_val) = match scan_exact_digits(bytes, p2 + 1, 2, allow_partial) {
                Ok(v) => v,
                Err(true) => return TimestampScan::NeedMore,
                Err(false) => return TimestampScan::Invalid,
            };
            if third_val > 59 {
                return TimestampScan::Invalid;
            }
            if p3 >= len {
                return if allow_partial {
                    TimestampScan::NeedMore
                } else {
                    TimestampScan::Invalid
                };
            }
            if bytes[p3] != b',' {
                return TimestampScan::Invalid;
            }
            let (p_out, millis) = match scan_exact_digits(bytes, p3 + 1, 3, allow_partial) {
                Ok(v) => v,
                Err(true) => return TimestampScan::NeedMore,
                Err(false) => return TimestampScan::Invalid,
            };
            let total = if first_overflow {
                None
            } else {
                first_val
                    .checked_mul(3_600_000)
                    .and_then(|v| v.checked_add(second_val * 60_000))
                    .and_then(|v| v.checked_add(third_val * 1_000))
                    .and_then(|v| v.checked_add(millis))
            };
            TimestampScan::Done(Timestamp {
                next: p_out,
                ms: total,
            })
        }
    }
}

fn scan_timing_line(bytes: &[u8], dialect: TranscriptDialect, allow_partial: bool) -> LineTiming {
    let len = bytes.len();
    let start = match scan_timestamp(bytes, 0, dialect, allow_partial) {
        TimestampScan::Done(ts) => ts,
        TimestampScan::NeedMore => return LineTiming::Incomplete,
        TimestampScan::Invalid => return LineTiming::Invalid,
    };
    let mut p = start.next;
    let ws_start = p;
    while p < len && is_ws_byte(bytes[p]) {
        p += 1;
    }
    if p == ws_start {
        if p >= len && allow_partial {
            return LineTiming::Incomplete;
        }
        return LineTiming::Invalid;
    }
    if p >= len {
        return if allow_partial {
            LineTiming::Incomplete
        } else {
            LineTiming::Invalid
        };
    }
    for &expected in b"-->" {
        if p >= len {
            return if allow_partial {
                LineTiming::Incomplete
            } else {
                LineTiming::Invalid
            };
        }
        if bytes[p] != expected {
            return LineTiming::Invalid;
        }
        p += 1;
    }
    let ws_start = p;
    while p < len && is_ws_byte(bytes[p]) {
        p += 1;
    }
    if p == ws_start {
        if p >= len && allow_partial {
            return LineTiming::Incomplete;
        }
        return LineTiming::Invalid;
    }
    if p >= len {
        return if allow_partial {
            LineTiming::Incomplete
        } else {
            LineTiming::Invalid
        };
    }
    let end = match scan_timestamp(bytes, p, dialect, allow_partial) {
        TimestampScan::Done(ts) => ts,
        TimestampScan::NeedMore => return LineTiming::Incomplete,
        TimestampScan::Invalid => return LineTiming::Invalid,
    };
    p = end.next;
    if p >= len || is_ws_byte(bytes[p]) {
        return LineTiming::Complete {
            start_ms: start.ms,
            end_ms: end.ms,
        };
    }
    LineTiming::Invalid
}

// --- decoding and shared text helpers --------------------------------

fn decode_transcript(bytes: &[u8]) -> Cow<'_, str> {
    let decoded = crate::encoding_impl::decode_replace(bytes, None);
    if memchr(0, decoded.text.as_bytes()).is_none() {
        return decoded.text;
    }
    Cow::Owned(decoded.text.replace('\0', "\u{FFFD}"))
}

fn has_vtt_signature_str(text: &str) -> bool {
    let bytes = text.as_bytes();
    if !bytes.starts_with(b"WEBVTT") {
        return false;
    }
    match bytes.get(6) {
        None => true,
        Some(&b) => matches!(b, b' ' | b'\t' | b'\r' | b'\n'),
    }
}

fn is_w3c_ws_char(ch: char) -> bool {
    matches!(ch, ' ' | '\t' | '\n' | '\r' | '\u{000C}')
}

fn is_blank_str(line: &str) -> bool {
    line.bytes().all(|b| b == b' ' || b == b'\t')
}

fn after_keyword<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let rest = line.strip_prefix(keyword)?;
    if rest.is_empty() || rest.starts_with(' ') || rest.starts_with('\t') {
        Some(rest)
    } else {
        None
    }
}

#[derive(Clone, Copy)]
struct TextLine<'a> {
    content: &'a str,
    line_no: usize,
}

#[derive(Clone, Copy)]
struct TextLines<'a> {
    text: &'a str,
    pos: usize,
    line_no: usize,
}

impl<'a> TextLines<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            text,
            pos: 0,
            line_no: 1,
        }
    }

    fn next(&mut self) -> Option<TextLine<'a>> {
        if self.pos >= self.text.len() {
            return None;
        }
        let rest = &self.text.as_bytes()[self.pos..];
        let (len, consume) = match memchr2(b'\r', b'\n', rest) {
            Some(idx) => {
                let consume = if rest[idx] == b'\r' && rest.get(idx + 1) == Some(&b'\n') {
                    2
                } else {
                    1
                };
                (idx, consume)
            }
            None => (rest.len(), 0),
        };
        let content = &self.text[self.pos..self.pos + len];
        self.pos += len + consume;
        let line_no = self.line_no;
        self.line_no += 1;
        Some(TextLine { content, line_no })
    }
}

fn next_nonblank<'a>(lines: &mut TextLines<'a>) -> Option<TextLine<'a>> {
    loop {
        let line = lines.next()?;
        if !is_blank_str(line.content) {
            return Some(line);
        }
    }
}

fn skip_until_blank(lines: &mut TextLines<'_>) {
    while let Some(line) = lines.next() {
        if is_blank_str(line.content) {
            break;
        }
    }
}

fn is_vtt_block_terminator(line: &str) -> bool {
    is_blank_str(line) || line.contains("-->")
}

/// Skip lines of a WebVTT block until a blank line (consumed) or a line
/// containing `"-->"` (rewound so the block loop reprocesses it as a cue,
/// per W3C WebVTT §6.1).
fn skip_vtt_block(lines: &mut TextLines<'_>) {
    loop {
        let before = *lines;
        let Some(line) = lines.next() else {
            break;
        };
        if is_blank_str(line.content) {
            break;
        }
        if line.content.contains("-->") {
            *lines = before;
            break;
        }
    }
}

// --- bounded accumulators ---------------------------------------------

struct CappedText {
    cap: usize,
    text: String,
    scalars: usize,
    full: bool,
    truncated: bool,
}

impl CappedText {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            text: String::new(),
            scalars: 0,
            full: false,
            truncated: false,
        }
    }

    fn push_char(&mut self, ch: char) {
        if self.full {
            return;
        }
        if self.scalars == self.cap {
            self.truncated = true;
            self.full = true;
            return;
        }
        self.text.push(ch);
        self.scalars += 1;
    }

    fn push_str(&mut self, value: &str) {
        if self.full {
            return;
        }
        for ch in value.chars() {
            self.push_char(ch);
            if self.full {
                break;
            }
        }
    }

    fn finish(self) -> (String, bool) {
        (self.text, self.truncated)
    }
}

struct TextAccumulator {
    text: String,
    cap: Option<usize>,
    overflow: bool,
}

impl TextAccumulator {
    fn new(cap: Option<usize>) -> Self {
        Self {
            text: String::new(),
            cap,
            overflow: false,
        }
    }

    fn push_str(&mut self, value: &str) -> bool {
        if self.overflow {
            return false;
        }
        if let Some(cap) = self.cap
            && value.len() > cap.saturating_sub(self.text.len())
        {
            self.overflow = true;
            return false;
        }
        self.text.push_str(value);
        true
    }
}

// --- WebVTT cue tokenizer ---------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum NodeKind {
    C,
    I,
    B,
    U,
    Ruby,
    Rt,
    V,
    Lang,
}

fn tag_name(name: &NameBuf) -> Option<NodeKind> {
    let value = name.as_str()?;
    match value {
        "c" => Some(NodeKind::C),
        "i" => Some(NodeKind::I),
        "b" => Some(NodeKind::B),
        "u" => Some(NodeKind::U),
        "ruby" => Some(NodeKind::Ruby),
        "rt" => Some(NodeKind::Rt),
        "v" => Some(NodeKind::V),
        "lang" => Some(NodeKind::Lang),
        _ => None,
    }
}

#[derive(Clone, Copy)]
struct NameBuf {
    bytes: [u8; 8],
    len: usize,
    overflow: bool,
}

impl NameBuf {
    fn new() -> Self {
        Self {
            bytes: [0; 8],
            len: 0,
            overflow: false,
        }
    }

    fn push_char(&mut self, ch: char) {
        if self.overflow {
            return;
        }
        if !ch.is_ascii() || self.len == self.bytes.len() {
            self.overflow = true;
            return;
        }
        self.bytes[self.len] = ch as u8;
        self.len += 1;
    }

    fn as_str(&self) -> Option<&str> {
        if self.overflow || self.len == 0 {
            return None;
        }
        std::str::from_utf8(&self.bytes[..self.len]).ok()
    }
}

struct CanonicalName {
    display: String,
    truncated: bool,
    digest: [u8; 32],
    scalars: u64,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct SpeakerKey {
    digest: [u8; 32],
    scalars: u64,
}

struct CanonicalNameBuilder {
    display: CappedText,
    hasher: Sha256,
    scalars: u64,
    started: bool,
    pending_space: bool,
}

impl CanonicalNameBuilder {
    fn new(cap: usize) -> Self {
        Self {
            display: CappedText::new(cap),
            hasher: Sha256::new(),
            scalars: 0,
            started: false,
            pending_space: false,
        }
    }

    fn emit(&mut self, ch: char) {
        let mut buf = [0u8; 4];
        self.hasher.update(ch.encode_utf8(&mut buf).as_bytes());
        self.scalars += 1;
        self.display.push_char(ch);
    }

    fn push_decoded(&mut self, ch: char) {
        if is_w3c_ws_char(ch) {
            if self.started {
                self.pending_space = true;
            }
            return;
        }
        if self.started && self.pending_space {
            self.emit(' ');
            self.pending_space = false;
        }
        self.started = true;
        self.emit(ch);
    }

    fn finish(self) -> CanonicalName {
        let (display, truncated) = self.display.finish();
        let finalized = self.hasher.finalize();
        let mut digest = [0u8; 32];
        digest.copy_from_slice(&finalized);
        CanonicalName {
            display,
            truncated,
            digest,
            scalars: self.scalars,
        }
    }
}

enum VoiceDecodeState {
    Normal,
    AfterAmp,
    AfterHash,
    AfterHex(char),
    Numeric { base: u64, value: u64 },
    Named { buf: String, name_chars: usize },
}

fn emit_unescaped(builder: &mut CanonicalNameBuilder, raw: &str) {
    let decoded = crate::html_impl::unescape(raw);
    for ch in decoded.chars() {
        builder.push_decoded(ch);
    }
}

fn emit_numeric(builder: &mut CanonicalNameBuilder, value: u64) {
    let decoded = crate::html_impl::classify_numeric_reference(value);
    for ch in decoded.chars() {
        builder.push_decoded(ch);
    }
}

struct VoiceRaw {
    raw_started: bool,
    raw_pending_space: bool,
    state: VoiceDecodeState,
    builder: CanonicalNameBuilder,
}

impl VoiceRaw {
    fn new(cap: usize) -> Self {
        Self {
            raw_started: false,
            raw_pending_space: false,
            state: VoiceDecodeState::Normal,
            builder: CanonicalNameBuilder::new(cap),
        }
    }

    fn push_char(&mut self, ch: char) {
        if is_w3c_ws_char(ch) {
            if self.raw_started {
                self.raw_pending_space = true;
            }
            return;
        }
        if self.raw_started && self.raw_pending_space {
            self.raw_pending_space = false;
            self.feed_raw(' ');
        }
        self.raw_started = true;
        self.feed_raw(ch);
    }

    fn feed_raw(&mut self, ch: char) {
        let mut next = Some(ch);
        while let Some(ch) = next.take() {
            let state = std::mem::replace(&mut self.state, VoiceDecodeState::Normal);
            match state {
                VoiceDecodeState::Normal => {
                    if ch == '&' {
                        self.state = VoiceDecodeState::AfterAmp;
                    } else {
                        self.builder.push_decoded(ch);
                    }
                }
                VoiceDecodeState::AfterAmp => {
                    if ch == '#' {
                        self.state = VoiceDecodeState::AfterHash;
                    } else if crate::html_impl::is_name_char(ch) {
                        let mut buf = String::with_capacity(33);
                        buf.push('&');
                        buf.push(ch);
                        self.state = VoiceDecodeState::Named { buf, name_chars: 1 };
                    } else {
                        self.builder.push_decoded('&');
                        next = Some(ch);
                    }
                }
                VoiceDecodeState::AfterHash => {
                    if ch == 'x' || ch == 'X' {
                        self.state = VoiceDecodeState::AfterHex(ch);
                    } else if let Some(digit) = ch.to_digit(10) {
                        self.state = VoiceDecodeState::Numeric {
                            base: 10,
                            value: u64::from(digit),
                        };
                    } else {
                        self.builder.push_decoded('&');
                        self.builder.push_decoded('#');
                        next = Some(ch);
                    }
                }
                VoiceDecodeState::AfterHex(marker) => {
                    if let Some(digit) = ch.to_digit(16) {
                        self.state = VoiceDecodeState::Numeric {
                            base: 16,
                            value: u64::from(digit),
                        };
                    } else {
                        self.builder.push_decoded('&');
                        self.builder.push_decoded('#');
                        self.builder.push_decoded(marker);
                        next = Some(ch);
                    }
                }
                VoiceDecodeState::Numeric { base, value } => {
                    if let Some(digit) = ch.to_digit(base as u32) {
                        let value = value
                            .saturating_mul(base)
                            .saturating_add(u64::from(digit))
                            .min(0x11_0000);
                        self.state = VoiceDecodeState::Numeric { base, value };
                    } else {
                        emit_numeric(&mut self.builder, value);
                        if ch != ';' {
                            next = Some(ch);
                        }
                    }
                }
                VoiceDecodeState::Named {
                    mut buf,
                    name_chars,
                } => {
                    if ch == ';' {
                        buf.push(';');
                        emit_unescaped(&mut self.builder, &buf);
                    } else if name_chars < 32 && crate::html_impl::is_name_char(ch) {
                        buf.push(ch);
                        self.state = VoiceDecodeState::Named {
                            buf,
                            name_chars: name_chars + 1,
                        };
                    } else {
                        emit_unescaped(&mut self.builder, &buf);
                        next = Some(ch);
                    }
                }
            }
        }
    }

    fn finish(mut self) -> CanonicalName {
        let state = std::mem::replace(&mut self.state, VoiceDecodeState::Normal);
        match state {
            VoiceDecodeState::Normal => {}
            VoiceDecodeState::AfterAmp => self.builder.push_decoded('&'),
            VoiceDecodeState::AfterHash => {
                self.builder.push_decoded('&');
                self.builder.push_decoded('#');
            }
            VoiceDecodeState::AfterHex(marker) => {
                self.builder.push_decoded('&');
                self.builder.push_decoded('#');
                self.builder.push_decoded(marker);
            }
            VoiceDecodeState::Numeric { value, .. } => {
                emit_numeric(&mut self.builder, value);
            }
            VoiceDecodeState::Named { buf, .. } => {
                emit_unescaped(&mut self.builder, &buf);
            }
        }
        self.builder.finish()
    }
}

enum VttState {
    Data,
    AfterLt,
    Timestamp,
    EndTagName { name: NameBuf },
    StartTagName { name: NameBuf },
    SkipStartTag { tag: Option<NodeKind> },
    VoiceClasses,
    VoiceAnnotation { raw: VoiceRaw },
}

enum TkError {
    Depth,
    Overflow,
    Entries,
}

#[derive(Clone, Copy)]
struct VttTokenLimits {
    field_cap: Option<usize>,
    entry_allowance: Option<usize>,
    text_allowance: Option<usize>,
}

enum VttTokenize {
    Done {
        text: String,
        speakers: Vec<String>,
        field_truncated: bool,
    },
    DepthExceeded {
        field_truncated: bool,
    },
    TextOverflow,
    EntryCapReached {
        field_truncated: bool,
    },
}

struct VttTokenizer {
    out: TextAccumulator,
    field_cap: Option<usize>,
    entry_allowance: Option<usize>,
    text_allowance: Option<usize>,
    staged_bytes: usize,
    stack: [NodeKind; MAX_NESTING_DEPTH],
    depth: usize,
    rt_depth: usize,
    speakers: Vec<String>,
    seen: HashSet<SpeakerKey>,
    state: VttState,
    field_truncated: bool,
}

impl VttTokenizer {
    fn new(limits: VttTokenLimits, cue_id_bytes: usize) -> Self {
        Self {
            out: TextAccumulator::new(None),
            field_cap: limits.field_cap,
            entry_allowance: limits.entry_allowance,
            text_allowance: limits.text_allowance,
            staged_bytes: if limits.text_allowance.is_some() {
                cue_id_bytes
            } else {
                0
            },
            stack: [NodeKind::C; MAX_NESTING_DEPTH],
            depth: 0,
            rt_depth: 0,
            speakers: Vec::new(),
            seen: HashSet::new(),
            state: VttState::Data,
            field_truncated: false,
        }
    }

    fn reserve_bytes(&mut self, bytes: usize) -> Result<(), TkError> {
        if let Some(limit) = self.text_allowance {
            if bytes > limit.saturating_sub(self.staged_bytes) {
                return Err(TkError::Overflow);
            }
            self.staged_bytes += bytes;
        }
        Ok(())
    }

    fn append(&mut self, value: &str) -> Result<(), TkError> {
        self.reserve_bytes(value.len())?;
        if self.out.push_str(value) {
            Ok(())
        } else {
            Err(TkError::Overflow)
        }
    }

    fn emit_data(&mut self, segment: &str) -> Result<(), TkError> {
        if self.rt_depth > 0 {
            return Ok(());
        }
        let decoded = crate::html_impl::unescape(segment);
        self.append(&decoded)
    }

    fn emit_newline(&mut self) -> Result<(), TkError> {
        if self.rt_depth > 0 {
            return Ok(());
        }
        self.append("\n")
    }

    fn process_start_tag(
        &mut self,
        tag: Option<NodeKind>,
        annotation: Option<VoiceRaw>,
    ) -> Result<(), TkError> {
        let Some(tag) = tag else {
            return Ok(());
        };
        let node = if tag == NodeKind::Rt {
            let current = if self.depth > 0 {
                Some(self.stack[self.depth - 1])
            } else {
                None
            };
            if current != Some(NodeKind::Ruby) {
                return Ok(());
            }
            NodeKind::Rt
        } else {
            tag
        };
        let voice = match (tag, annotation) {
            (NodeKind::V, Some(raw)) => {
                let name = raw.finish();
                self.field_truncated |= name.truncated;
                Some(name)
            }
            _ => None,
        };
        if self.depth >= MAX_NESTING_DEPTH {
            return Err(TkError::Depth);
        }
        if let Some(name) = voice
            && name.scalars != 0
        {
            let key = SpeakerKey {
                digest: name.digest,
                scalars: name.scalars,
            };
            if !self.seen.contains(&key) {
                if let Some(entries) = self.entry_allowance
                    && self.speakers.len() >= entries.saturating_sub(1)
                {
                    return Err(TkError::Entries);
                }
                self.reserve_bytes(name.display.len())?;
                self.seen.insert(key);
                self.speakers.push(name.display);
            }
        }
        if node == NodeKind::Rt {
            self.rt_depth += 1;
        }
        self.stack[self.depth] = node;
        self.depth += 1;
        Ok(())
    }

    fn process_end_tag(&mut self, tag: NodeKind) {
        if self.depth == 0 {
            return;
        }
        let current = self.stack[self.depth - 1];
        if tag == NodeKind::Ruby && current == NodeKind::Rt {
            // W3C §6.4: </ruby> in a Ruby Text Object closes both that
            // object and its parent Ruby Object.
            self.depth -= 2;
            self.rt_depth -= 1;
        } else if current == tag {
            self.depth -= 1;
            if tag == NodeKind::Rt {
                self.rt_depth -= 1;
            }
        }
    }

    fn feed_line(&mut self, line: &str, newline_after: bool) -> Result<(), TkError> {
        let mut pos = 0;
        while pos < line.len() {
            match self.state {
                VttState::Data => {
                    let rest = &line[pos..];
                    match memchr(b'<', rest.as_bytes()) {
                        Some(idx) => {
                            if idx > 0 {
                                self.emit_data(&rest[..idx])?;
                            }
                            pos += idx + 1;
                            self.state = VttState::AfterLt;
                        }
                        None => {
                            self.emit_data(rest)?;
                            pos = line.len();
                        }
                    }
                }
                _ => {
                    let ch = line[pos..]
                        .chars()
                        .next()
                        .expect("pos is a char boundary inside the line");
                    pos += ch.len_utf8();
                    self.feed_token_char(ch)?;
                }
            }
        }
        if newline_after {
            match self.state {
                VttState::Data => self.emit_newline()?,
                _ => self.feed_token_char('\n')?,
            }
        }
        Ok(())
    }

    fn feed_token_char(&mut self, ch: char) -> Result<(), TkError> {
        let state = std::mem::replace(&mut self.state, VttState::Data);
        match state {
            VttState::Data => {}
            VttState::AfterLt => {
                if ch == '/' {
                    self.state = VttState::EndTagName {
                        name: NameBuf::new(),
                    };
                } else if ch.is_ascii_digit() {
                    self.state = VttState::Timestamp;
                } else {
                    let mut name = NameBuf::new();
                    name.push_char(ch);
                    let delimiter = matches!(ch, '>' | '.') || is_w3c_ws_char(ch);
                    if delimiter {
                        let tag = tag_name(&name);
                        if ch == '>' {
                            self.process_start_tag(tag, None)?;
                            self.state = VttState::Data;
                        } else if ch == '.' {
                            self.state = if tag == Some(NodeKind::V) {
                                VttState::VoiceClasses
                            } else {
                                VttState::SkipStartTag { tag }
                            };
                        } else if tag == Some(NodeKind::V) {
                            self.state = VttState::VoiceAnnotation {
                                raw: VoiceRaw::new(self.field_cap.unwrap_or(usize::MAX)),
                            };
                        } else {
                            self.state = VttState::SkipStartTag { tag };
                        }
                    } else {
                        self.state = VttState::StartTagName { name };
                    }
                }
            }
            VttState::Timestamp => {
                self.state = if ch == '>' {
                    VttState::Data
                } else {
                    VttState::Timestamp
                };
            }
            VttState::EndTagName { mut name } => {
                if ch == '>' {
                    if let Some(tag) = tag_name(&name) {
                        self.process_end_tag(tag);
                    }
                    self.state = VttState::Data;
                } else {
                    name.push_char(ch);
                    self.state = VttState::EndTagName { name };
                }
            }
            VttState::StartTagName { mut name } => {
                if ch == '>' {
                    let tag = tag_name(&name);
                    self.process_start_tag(tag, None)?;
                    self.state = VttState::Data;
                } else if ch == '.' {
                    let tag = tag_name(&name);
                    self.state = if tag == Some(NodeKind::V) {
                        VttState::VoiceClasses
                    } else {
                        VttState::SkipStartTag { tag }
                    };
                } else if is_w3c_ws_char(ch) {
                    let tag = tag_name(&name);
                    self.state = if tag == Some(NodeKind::V) {
                        VttState::VoiceAnnotation {
                            raw: VoiceRaw::new(self.field_cap.unwrap_or(usize::MAX)),
                        }
                    } else {
                        VttState::SkipStartTag { tag }
                    };
                } else {
                    name.push_char(ch);
                    self.state = VttState::StartTagName { name };
                }
            }
            VttState::SkipStartTag { tag } => {
                if ch == '>' {
                    self.process_start_tag(tag, None)?;
                    self.state = VttState::Data;
                } else {
                    self.state = VttState::SkipStartTag { tag };
                }
            }
            VttState::VoiceClasses => {
                if ch == '>' {
                    self.process_start_tag(Some(NodeKind::V), None)?;
                    self.state = VttState::Data;
                } else if is_w3c_ws_char(ch) {
                    self.state = VttState::VoiceAnnotation {
                        raw: VoiceRaw::new(self.field_cap.unwrap_or(usize::MAX)),
                    };
                } else {
                    self.state = VttState::VoiceClasses;
                }
            }
            VttState::VoiceAnnotation { mut raw } => {
                if ch == '>' {
                    self.process_start_tag(Some(NodeKind::V), Some(raw))?;
                    self.state = VttState::Data;
                } else {
                    raw.push_char(ch);
                    self.state = VttState::VoiceAnnotation { raw };
                }
            }
        }
        Ok(())
    }

    fn finish(mut self) -> VttTokenize {
        let state = std::mem::replace(&mut self.state, VttState::Data);
        let mut error = None;
        match state {
            VttState::Data | VttState::AfterLt | VttState::Timestamp => {}
            VttState::EndTagName { name, .. } => {
                if let Some(tag) = tag_name(&name) {
                    self.process_end_tag(tag);
                }
            }
            VttState::StartTagName { name } => {
                let tag = tag_name(&name);
                if let Err(err) = self.process_start_tag(tag, None) {
                    error = Some(err);
                }
            }
            VttState::SkipStartTag { tag } => {
                if let Err(err) = self.process_start_tag(tag, None) {
                    error = Some(err);
                }
            }
            VttState::VoiceClasses => {
                if let Err(err) = self.process_start_tag(Some(NodeKind::V), None) {
                    error = Some(err);
                }
            }
            VttState::VoiceAnnotation { raw } => {
                if let Err(err) = self.process_start_tag(Some(NodeKind::V), Some(raw)) {
                    error = Some(err);
                }
            }
        }
        if let Some(err) = error {
            return match err {
                TkError::Depth => VttTokenize::DepthExceeded {
                    field_truncated: self.field_truncated,
                },
                TkError::Overflow => VttTokenize::TextOverflow,
                TkError::Entries => VttTokenize::EntryCapReached {
                    field_truncated: self.field_truncated,
                },
            };
        }
        VttTokenize::Done {
            text: self.out.text,
            speakers: self.speakers,
            field_truncated: self.field_truncated,
        }
    }
}

fn tokenize_vtt_payload(
    lines: &mut TextLines<'_>,
    limits: VttTokenLimits,
    cue_id_bytes: usize,
) -> VttTokenize {
    let mut tokenizer = VttTokenizer::new(limits, cue_id_bytes);
    loop {
        let before = *lines;
        let Some(line) = lines.next() else {
            break;
        };
        if is_blank_str(line.content) {
            break;
        }
        if line.content.contains("-->") {
            *lines = before;
            break;
        }
        let newline_after = {
            let mut peek = *lines;
            peek.next()
                .is_some_and(|next| !is_vtt_block_terminator(next.content))
        };
        match tokenizer.feed_line(line.content, newline_after) {
            Ok(()) => {}
            Err(TkError::Depth) => {
                skip_vtt_block(lines);
                return VttTokenize::DepthExceeded {
                    field_truncated: tokenizer.field_truncated,
                };
            }
            Err(TkError::Overflow) => return VttTokenize::TextOverflow,
            Err(TkError::Entries) => {
                return VttTokenize::EntryCapReached {
                    field_truncated: tokenizer.field_truncated,
                };
            }
        }
    }
    tokenizer.finish()
}

// --- SRT tokenizer ----------------------------------------------------

fn is_ascii_ws_byte(byte: u8) -> bool {
    byte == b' ' || byte == b'\t'
}

fn is_srt_br_tag(candidate: &str) -> bool {
    let inner = &candidate[1..candidate.len() - 1];
    if inner.len() < 2 || !inner.as_bytes()[..2].eq_ignore_ascii_case(b"br") {
        return false;
    }
    let rest = &inner.as_bytes()[2..];
    let mut idx = 0;
    while idx < rest.len() && is_ascii_ws_byte(rest[idx]) {
        idx += 1;
    }
    if idx < rest.len() && rest[idx] == b'/' {
        idx += 1;
    }
    while idx < rest.len() && is_ascii_ws_byte(rest[idx]) {
        idx += 1;
    }
    idx == rest.len()
}

fn is_srt_allowlisted_tag(candidate: &str) -> bool {
    let inner = &candidate[1..candidate.len() - 1];
    let (closing, body) = match inner.strip_prefix('/') {
        Some(rest) => (true, rest.as_bytes()),
        None => (false, inner.as_bytes()),
    };
    for name in [b"b".as_slice(), b"i", b"u", b"s", b"font"] {
        if body.len() < name.len() || !body[..name.len()].eq_ignore_ascii_case(name) {
            continue;
        }
        let tail = &body[name.len()..];
        if closing {
            if tail.iter().all(|&b| is_ascii_ws_byte(b)) {
                return true;
            }
        } else if tail.is_empty()
            || is_ascii_ws_byte(tail[0])
            || (tail[0] == b'/' && tail[1..].iter().all(|&b| is_ascii_ws_byte(b)))
        {
            return true;
        }
    }
    false
}

fn srt_tokenize_line(line: &str, out: &mut TextAccumulator) -> Result<(), ()> {
    let bytes = line.as_bytes();
    let mut pos = 0;
    let mut no_closing_gt = false;
    let mut no_closing_brace = false;
    while pos < bytes.len() {
        match bytes[pos] {
            b'<' => {
                if no_closing_gt {
                    if !out.push_str("<") {
                        return Err(());
                    }
                    pos += 1;
                    continue;
                }
                let rest = &line[pos..];
                let Some(tag) = crate::html_impl::scan_tag(rest.as_bytes(), 0) else {
                    no_closing_gt = true;
                    if !out.push_str("<") {
                        return Err(());
                    }
                    pos += 1;
                    continue;
                };
                let candidate = &rest[..tag.end];
                if is_srt_br_tag(candidate) {
                    if !out.push_str("\n") {
                        return Err(());
                    }
                } else if !is_srt_allowlisted_tag(candidate) && !out.push_str(candidate) {
                    return Err(());
                }
                pos += tag.end;
            }
            b'{' => {
                if no_closing_brace {
                    if !out.push_str("{") {
                        return Err(());
                    }
                    pos += 1;
                    continue;
                }
                let rest = &line[pos..];
                if rest.as_bytes().get(1) == Some(&b'\\') {
                    let Some(close) = memchr(b'}', rest.as_bytes()) else {
                        no_closing_brace = true;
                        if !out.push_str("{") {
                            return Err(());
                        }
                        pos += 1;
                        continue;
                    };
                    pos += close + 1;
                } else if !out.push_str("{") {
                    return Err(());
                } else {
                    pos += 1;
                }
            }
            _ => {
                let rest = &line[pos..];
                match memchr2(b'<', b'{', rest.as_bytes()) {
                    Some(idx) if idx > 0 => {
                        if !out.push_str(&rest[..idx]) {
                            return Err(());
                        }
                        pos += idx;
                    }
                    Some(_) => {
                        if !out.push_str(&rest[..1]) {
                            return Err(());
                        }
                        pos += 1;
                    }
                    None => {
                        return if out.push_str(rest) { Ok(()) } else { Err(()) };
                    }
                }
            }
        }
    }
    Ok(())
}

enum SrtTokenize {
    Done(String),
    TextOverflow,
}

fn tokenize_srt_payload(lines: &mut TextLines<'_>, text_cap: Option<usize>) -> SrtTokenize {
    let mut out = TextAccumulator::new(text_cap);
    let mut saw_line = false;
    while let Some(line) = lines.next() {
        if is_blank_str(line.content) {
            break;
        }
        if saw_line && !out.push_str("\n") {
            return SrtTokenize::TextOverflow;
        }
        saw_line = true;
        if srt_tokenize_line(line.content, &mut out).is_err() {
            return SrtTokenize::TextOverflow;
        }
    }
    SrtTokenize::Done(out.text)
}

// --- the transcript parser --------------------------------------------

struct Parser {
    dialect: TranscriptDialect,
    budget: Option<StructureBudget>,
    cues: Vec<VttCue>,
    header: Option<String>,
    notes: Vec<String>,
    unreadable_parts: Vec<String>,
    saw_valid_cue: bool,
    halted: bool,
}

impl Parser {
    fn new(dialect: TranscriptDialect, budget: Option<StructureBudget>) -> Self {
        Self {
            dialect,
            budget,
            cues: Vec::new(),
            header: None,
            notes: Vec::new(),
            unreadable_parts: Vec::new(),
            saw_valid_cue: false,
            halted: false,
        }
    }

    /// Charge one emitted entry against the structure budget when present.
    /// Refusal latches `self.halted`; any metadata-field cap on the entry is
    /// recorded even if the entry cap omits the entry before admission.
    fn admit_entry_bytes(&mut self, text_bytes: usize, field_truncated: bool) -> bool {
        let Some(budget) = self.budget.as_mut() else {
            return true;
        };
        if field_truncated {
            budget.note_field_truncated();
        }
        match budget.admit(text_bytes, field_truncated) {
            Admission::Admitted => true,
            Admission::EntryCapReached | Admission::TextBudgetReached => {
                self.halted = true;
                false
            }
        }
    }

    fn admit_header(&mut self, header: String, field_truncated: bool) {
        if self.budget.is_none() {
            return;
        }
        if self.admit_entry_bytes(header.len(), field_truncated) {
            self.header = Some(header);
        }
    }

    fn note_text_overflow(&mut self) {
        if let Some(budget) = self.budget.as_mut() {
            budget.note_text_overflow();
        }
        self.halted = true;
    }

    fn admit_note(&mut self, body: String, overflow: bool) {
        if self.budget.is_none() {
            return;
        }
        if overflow {
            self.note_text_overflow();
            return;
        }
        if self.admit_entry_bytes(body.len(), false) {
            self.notes.push(body);
        }
    }

    fn admit_cue(&mut self, mut cue: VttCue, field_truncated: bool) {
        if let Some(budget) = self.budget.as_mut() {
            if field_truncated {
                budget.note_field_truncated();
            }
            let speaker_count = cue.speakers.len();
            if speaker_count > 0
                && budget.remaining_entries() < 1usize.saturating_add(speaker_count)
            {
                budget.note_entries_truncated();
                self.halted = true;
                return;
            }
            let bytes = cue
                .text
                .len()
                .saturating_add(cue.cue_id.as_ref().map_or(0, String::len))
                .saturating_add(cue.speakers.iter().map(String::len).sum::<usize>());
            match budget.admit(bytes, field_truncated) {
                Admission::Admitted => {}
                Admission::EntryCapReached | Admission::TextBudgetReached => {
                    self.halted = true;
                    return;
                }
            }
            for _ in 0..speaker_count {
                if !budget.admit_entry(false) {
                    self.halted = true;
                    return;
                }
            }
        }
        cue.index = self.cues.len();
        self.cues.push(cue);
    }

    fn record_diagnostic(&mut self, line_no: usize, reason: &str) {
        if self.budget.is_none() {
            return;
        }
        if self.unreadable_parts.len() >= MAX_UNREADABLE_PARTS {
            if let Some(budget) = self.budget.as_mut() {
                budget.note_entries_truncated();
            }
            return;
        }
        let raw = format!("line {line_no}: {reason}");
        let (capped, cut) = cap_field(&raw);
        if self.admit_entry_bytes(capped.len(), cut) {
            self.unreadable_parts.push(capped.to_string());
        }
    }

    fn cap_cue_id(&self, line: &str) -> (Option<String>, bool) {
        if self.budget.is_some() {
            let (capped, cut) = cap_field(line);
            (Some(capped.to_string()), cut)
        } else {
            (None, false)
        }
    }

    /// Classify a block's timing start, skipping and diagnosing a malformed
    /// or stray block. Returns `(optional cue id, timing line number, start,
    /// end)` for a valid cue block.
    fn parse_timing_block<'a>(
        &mut self,
        first_line: TextLine<'a>,
        lines: &mut TextLines<'a>,
        dialect: TranscriptDialect,
    ) -> Option<(Option<&'a str>, usize, u64, u64)> {
        match scan_timing_line(first_line.content.as_bytes(), dialect, false) {
            LineTiming::Complete {
                start_ms: Some(start_ms),
                end_ms: Some(end_ms),
            } => Some((None, first_line.line_no, start_ms, end_ms)),
            LineTiming::Complete { .. } => {
                self.record_diagnostic(first_line.line_no, "timestamp overflow");
                skip_until_blank(lines);
                None
            }
            LineTiming::Invalid | LineTiming::Incomplete => {
                if first_line.content.contains("-->") {
                    self.record_diagnostic(first_line.line_no, "malformed timing");
                    skip_until_blank(lines);
                    return None;
                }
                let mut peek = *lines;
                match peek.next() {
                    Some(second) if !is_blank_str(second.content) => {
                        match scan_timing_line(second.content.as_bytes(), dialect, false) {
                            LineTiming::Complete {
                                start_ms: Some(start_ms),
                                end_ms: Some(end_ms),
                            } => {
                                if dialect == TranscriptDialect::Srt
                                    && !is_index_line(first_line.content.as_bytes())
                                {
                                    self.record_diagnostic(first_line.line_no, "stray block");
                                    skip_until_blank(lines);
                                    return None;
                                }
                                let _ = lines.next();
                                Some((Some(first_line.content), second.line_no, start_ms, end_ms))
                            }
                            LineTiming::Complete { .. } => {
                                self.record_diagnostic(second.line_no, "timestamp overflow");
                                skip_until_blank(lines);
                                None
                            }
                            LineTiming::Invalid | LineTiming::Incomplete => {
                                if second.content.contains("-->") {
                                    self.record_diagnostic(second.line_no, "malformed timing");
                                } else {
                                    self.record_diagnostic(first_line.line_no, "stray block");
                                }
                                skip_until_blank(lines);
                                None
                            }
                        }
                    }
                    _ => {
                        self.record_diagnostic(first_line.line_no, "stray block");
                        skip_until_blank(lines);
                        None
                    }
                }
            }
        }
    }

    fn parse(mut self, text: &str) -> Result<VttStructure, DocumentError> {
        match self.dialect {
            TranscriptDialect::Vtt => self.parse_vtt(text)?,
            TranscriptDialect::Srt => self.parse_srt(text)?,
        }
        let (entries_truncated, text_truncated) = match self.budget.as_ref() {
            Some(budget) => (budget.entries_truncated(), budget.text_truncated()),
            None => (false, false),
        };
        Ok(VttStructure {
            cues: std::mem::take(&mut self.cues),
            header: self.header.take(),
            notes: std::mem::take(&mut self.notes),
            unreadable_parts: std::mem::take(&mut self.unreadable_parts),
            entries_truncated,
            text_truncated,
        })
    }

    fn parse_vtt(&mut self, text: &str) -> Result<(), DocumentError> {
        if !has_vtt_signature_str(text) {
            return Err(DocumentError::Convert(
                "vtt: missing WEBVTT signature".into(),
            ));
        }
        let mut lines = TextLines::new(text);
        let first = lines.next().expect("signature implies a first line");
        let mut header_acc = self
            .budget
            .is_some()
            .then(|| CappedText::new(DEFAULT_STRUCTURE_FIELD_CHARS));
        let mut header_piece = false;
        let trailing = first.content[6..].trim_start_matches([' ', '\t']);
        if !trailing.is_empty() {
            if let Some(acc) = header_acc.as_mut() {
                acc.push_str(trailing);
            }
            header_piece = true;
        }
        loop {
            let before = lines;
            let Some(line) = lines.next() else {
                break;
            };
            if is_blank_str(line.content) {
                break;
            }
            if line.content.contains("-->") {
                lines = before;
                break;
            }
            if let Some(acc) = header_acc.as_mut() {
                if header_piece {
                    acc.push_str("\n");
                }
                acc.push_str(line.content);
            }
            header_piece = true;
        }
        if let Some(acc) = header_acc {
            let (header, cut) = acc.finish();
            if !header.is_empty() {
                self.admit_header(header, cut);
            }
        }
        if self.halted {
            return Ok(());
        }
        while let Some(first_line) = next_nonblank(&mut lines) {
            if let Some(rest) = after_keyword(first_line.content, "NOTE") {
                self.parse_vtt_note(rest, &mut lines);
                if self.halted {
                    break;
                }
                continue;
            }
            if after_keyword(first_line.content, "STYLE").is_some()
                || after_keyword(first_line.content, "REGION").is_some()
            {
                skip_vtt_block(&mut lines);
                continue;
            }
            let Some((cue_id_line, timing_line_no, start_ms, end_ms)) =
                self.parse_timing_block(first_line, &mut lines, TranscriptDialect::Vtt)
            else {
                if self.halted {
                    break;
                }
                continue;
            };
            let (cue_id, mut field_truncated) = match cue_id_line {
                Some(line) => self.cap_cue_id(line),
                None => (None, false),
            };
            if let Some(budget) = self.budget.as_mut()
                && !budget.has_entries()
            {
                if field_truncated {
                    budget.note_field_truncated();
                }
                self.halted = true;
                break;
            }
            let allowance = self
                .budget
                .as_ref()
                .map(|budget| (budget.remaining_entries(), budget.remaining_text_bytes()));
            let cue_id_bytes = cue_id.as_ref().map_or(0, String::len);
            let limits = VttTokenLimits {
                field_cap: self
                    .budget
                    .is_some()
                    .then_some(DEFAULT_STRUCTURE_FIELD_CHARS),
                entry_allowance: allowance.map(|(entries, _)| entries),
                text_allowance: allowance.map(|(_, bytes)| bytes),
            };
            let outcome = tokenize_vtt_payload(&mut lines, limits, cue_id_bytes);
            match outcome {
                VttTokenize::Done {
                    text,
                    speakers,
                    field_truncated: markup_truncated,
                } => {
                    field_truncated |= markup_truncated;
                    self.saw_valid_cue = true;
                    let cue = VttCue {
                        index: 0,
                        cue_id,
                        start_ms,
                        end_ms,
                        speakers,
                        text,
                    };
                    self.admit_cue(cue, field_truncated);
                    if self.halted {
                        break;
                    }
                }
                VttTokenize::DepthExceeded {
                    field_truncated: markup_truncated,
                } => {
                    field_truncated |= markup_truncated;
                    if field_truncated && let Some(budget) = self.budget.as_mut() {
                        budget.note_field_truncated();
                    }
                    self.record_diagnostic(timing_line_no, "cue nesting exceeds depth limit");
                    if self.halted {
                        break;
                    }
                }
                VttTokenize::TextOverflow => {
                    self.note_text_overflow();
                    break;
                }
                VttTokenize::EntryCapReached {
                    field_truncated: markup_truncated,
                } => {
                    field_truncated |= markup_truncated;
                    if let Some(budget) = self.budget.as_mut() {
                        if field_truncated {
                            budget.note_field_truncated();
                        }
                        budget.note_entries_truncated();
                    }
                    self.halted = true;
                    break;
                }
            }
        }
        Ok(())
    }

    fn parse_vtt_note(&mut self, rest: &str, lines: &mut TextLines<'_>) {
        let rest = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('\t'))
            .unwrap_or(rest);
        if self.budget.is_none() {
            skip_vtt_block(lines);
            return;
        }
        if self
            .budget
            .as_mut()
            .is_some_and(|budget| !budget.has_entries())
        {
            self.halted = true;
            return;
        }
        let cap = self
            .budget
            .as_ref()
            .map_or(0, StructureBudget::remaining_text_bytes);
        let mut acc = TextAccumulator::new(Some(cap));
        let mut has_content = false;
        if !rest.is_empty() {
            has_content = true;
            acc.push_str(rest);
        }
        loop {
            let before = *lines;
            let Some(line) = lines.next() else {
                break;
            };
            if is_blank_str(line.content) {
                break;
            }
            if line.content.contains("-->") {
                *lines = before;
                break;
            }
            if has_content {
                acc.push_str("\n");
            }
            has_content = true;
            acc.push_str(line.content);
        }
        let overflow = acc.overflow;
        self.admit_note(acc.text, overflow);
    }

    fn parse_srt(&mut self, text: &str) -> Result<(), DocumentError> {
        if has_vtt_signature_str(text) {
            return Err(DocumentError::Convert(
                "srt: input carries a WebVTT signature".into(),
            ));
        }
        let mut lines = TextLines::new(text);
        while let Some(first_line) = next_nonblank(&mut lines) {
            let Some((cue_id_line, _timing_line_no, start_ms, end_ms)) =
                self.parse_timing_block(first_line, &mut lines, TranscriptDialect::Srt)
            else {
                if self.halted {
                    break;
                }
                continue;
            };
            let (cue_id, field_truncated) = match cue_id_line {
                Some(line) => self.cap_cue_id(line),
                None => (None, false),
            };
            self.saw_valid_cue = true;
            if let Some(budget) = self.budget.as_mut()
                && !budget.has_entries()
            {
                if field_truncated {
                    budget.note_field_truncated();
                }
                self.halted = true;
                break;
            }
            let text_cap = self
                .budget
                .as_ref()
                .map(StructureBudget::remaining_text_bytes);
            let outcome = tokenize_srt_payload(&mut lines, text_cap);
            match outcome {
                SrtTokenize::Done(text) => {
                    let cue = VttCue {
                        index: 0,
                        cue_id,
                        start_ms,
                        end_ms,
                        speakers: Vec::new(),
                        text,
                    };
                    self.admit_cue(cue, field_truncated);
                    if self.halted {
                        break;
                    }
                }
                SrtTokenize::TextOverflow => {
                    self.note_text_overflow();
                    break;
                }
            }
        }
        if !self.saw_valid_cue {
            return Err(DocumentError::Convert("srt: no valid subtitle cues".into()));
        }
        Ok(())
    }
}

// --- entry points and rendering ---------------------------------------

pub(super) fn parse_cues(
    bytes: &[u8],
    dialect: TranscriptDialect,
) -> Result<Vec<VttCue>, DocumentError> {
    let text = decode_transcript(bytes);
    let structure = Parser::new(dialect, None).parse(&text)?;
    Ok(structure.cues)
}

pub(super) fn parse_structure(
    bytes: &[u8],
    dialect: TranscriptDialect,
) -> Result<VttStructure, DocumentError> {
    let text = decode_transcript(bytes);
    structure_from_text(&text, dialect, Some(StructureBudget::new()))
}

pub(super) fn structure_from_text(
    text: &str,
    dialect: TranscriptDialect,
    budget: Option<StructureBudget>,
) -> Result<VttStructure, DocumentError> {
    Parser::new(dialect, budget).parse(text)
}

fn render(cues: &[VttCue], markdown: bool) -> String {
    let mut out = String::new();
    let mut first = true;
    for cue in cues {
        if cue.text.trim().is_empty() {
            continue;
        }
        if !first {
            out.push_str("\n\n");
        }
        first = false;
        if let Some(speaker) = cue.speaker() {
            if markdown {
                out.push_str("**");
                out.push_str(speaker);
                out.push_str(":** ");
            } else {
                out.push_str(speaker);
                out.push_str(": ");
            }
        }
        out.push_str(&cue.text);
    }
    out
}

pub(super) fn render_markdown(cues: &[VttCue]) -> String {
    render(cues, true)
}

pub(super) fn render_text(cues: &[VttCue]) -> String {
    render(cues, false)
}
