//! The HTML lane's byte-boundary encoding decision, shared by every surface
//! that reads HTML text: the document body (`html_prepared`), the title scan,
//! and `msg_impl`'s absent-codepage `PR_HTML` bodies. It depends only on
//! `memchr`, `encoding_rs`, and `chardetng`, so it carries no document type
//! and both the documents module and the MSG module can reach it.

use std::borrow::Cow;

use chardetng::{EncodingDetector, Iso2022JpDetection, Utf8Detection};
use encoding_rs::Encoding;
use memchr::memchr;

/// WHATWG HTML §13.2.3.2 prescan window: only the first 1,024 bytes are
/// scanned for `<meta charset>` / `<meta http-equiv="content-type">`.
pub(crate) const HTML_META_PRESCAN_BYTES: usize = 1024;

/// Bounded `chardetng` fallback sample window when an HTML document has no
/// BOM, no recognized `<meta>` charset, and fails UTF-8 validation.
const HTML_CHARDET_SAMPLE_BYTES: usize = 64 * 1024;

pub(crate) fn is_html_whitespace(b: u8) -> bool {
    matches!(b, b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

/// WHATWG HTML §13.2.3.2 "get an attribute" over a bounded prescan slice.
/// Zero-alloc: returns raw `(name, value)` byte slices and strictly advances
/// `pos` whenever `Some` is returned.
fn next_meta_attribute<'a>(head: &'a [u8], pos: &mut usize) -> Option<(&'a [u8], &'a [u8])> {
    while *pos < head.len() && (is_html_whitespace(head[*pos]) || head[*pos] == b'/') {
        *pos += 1;
    }
    if *pos >= head.len() || head[*pos] == b'>' {
        return None;
    }
    let name_start = *pos;
    let name_end;
    let mut has_equals = false;
    loop {
        if *pos >= head.len() {
            return None;
        }
        let b = head[*pos];
        if b == b'=' && *pos > name_start {
            name_end = *pos;
            *pos += 1;
            has_equals = true;
            break;
        }
        if is_html_whitespace(b) {
            name_end = *pos;
            break;
        }
        if b == b'/' || b == b'>' {
            return Some((&head[name_start..*pos], b""));
        }
        *pos += 1;
    }
    let name = &head[name_start..name_end];
    if !has_equals {
        while *pos < head.len() && is_html_whitespace(head[*pos]) {
            *pos += 1;
        }
        if *pos >= head.len() {
            return None;
        }
        if head[*pos] != b'=' {
            return Some((name, b""));
        }
        *pos += 1;
    }
    while *pos < head.len() && is_html_whitespace(head[*pos]) {
        *pos += 1;
    }
    if *pos >= head.len() {
        return None;
    }
    match head[*pos] {
        b'"' | b'\'' => {
            let quote = head[*pos];
            *pos += 1;
            let val_start = *pos;
            let Some(rel_end) = memchr(quote, &head[val_start..]) else {
                *pos = head.len();
                return None;
            };
            let val = &head[val_start..val_start + rel_end];
            *pos = val_start + rel_end + 1;
            Some((name, val))
        }
        b'>' => Some((name, b"")),
        _ => {
            let val_start = *pos;
            while *pos < head.len() && !is_html_whitespace(head[*pos]) && head[*pos] != b'>' {
                *pos += 1;
            }
            if *pos >= head.len() {
                // Truncated at the 1,024-byte cap (or EOF without '>'):
                // ignore an incomplete unquoted value.
                return None;
            }
            Some((name, &head[val_start..*pos]))
        }
    }
}

/// WHATWG HTML §2.5.4 "extract an encoding from a meta element" `content`
/// attribute value (supporting double-quoted, single-quoted, and unquoted
/// `charset=`), ignoring `REPLACEMENT` encodings via
/// `Encoding::for_label_no_replacement`.
fn extract_charset_from_content(value: &[u8]) -> Option<&'static Encoding> {
    const NEEDLE: &[u8; 7] = b"charset";
    let mut pos = 0;
    while pos + NEEDLE.len() <= value.len() {
        let rel = value[pos..]
            .windows(NEEDLE.len())
            .position(|w| w.eq_ignore_ascii_case(NEEDLE))?;
        pos += rel + NEEDLE.len();
        while pos < value.len() && is_html_whitespace(value[pos]) {
            pos += 1;
        }
        if pos >= value.len() || value[pos] != b'=' {
            continue;
        }
        pos += 1;
        while pos < value.len() && is_html_whitespace(value[pos]) {
            pos += 1;
        }
        if pos >= value.len() {
            return None;
        }
        let label = match value[pos] {
            b'"' | b'\'' => {
                let quote = value[pos];
                let start = pos + 1;
                let rel_end = memchr(quote, &value[start..])?;
                &value[start..start + rel_end]
            }
            _ => {
                let start = pos;
                while pos < value.len() && !is_html_whitespace(value[pos]) && value[pos] != b';' {
                    pos += 1;
                }
                &value[start..pos]
            }
        };
        return Encoding::for_label_no_replacement(label);
    }
    None
}

/// WHATWG HTML §13.2.3.2 remapping for `<meta>`-declared encodings:
/// ASCII-compatible `<meta>` bytes declaring UTF-16 map to UTF-8, and
/// `x-user-defined` maps to Windows-1252.
fn remap_meta_encoding(enc: &'static Encoding) -> &'static Encoding {
    if enc == encoding_rs::UTF_16LE || enc == encoding_rs::UTF_16BE {
        encoding_rs::UTF_8
    } else if enc == encoding_rs::X_USER_DEFINED {
        encoding_rs::WINDOWS_1252
    } else {
        enc
    }
}

/// Bounded WHATWG `<meta>` charset prescan over the first 1,024 bytes.
/// Linear and zero-allocation; stops at the first `<meta>` yielding a
/// non-replacement encoding.
fn prescan_meta_charset(bytes: &[u8]) -> Option<&'static Encoding> {
    let head = &bytes[..bytes.len().min(HTML_META_PRESCAN_BYTES)];
    let mut pos = 0;
    while let Some(rel) = memchr(b'<', &head[pos..]) {
        pos += rel;
        if head[pos..].starts_with(b"<!--") {
            // Advance to the first '>' preceded by '--', which also closes
            // the short forms `<!-->` and `<!--->`.
            if let Some(end) = head[pos + 2..].windows(3).position(|w| w == b"-->") {
                pos += 2 + end + 3;
                continue;
            }
            break;
        }
        if head
            .get(pos + 1..pos + 5)
            .is_some_and(|tag| tag.eq_ignore_ascii_case(b"meta"))
            && head
                .get(pos + 5)
                .is_some_and(|&b| is_html_whitespace(b) || b == b'/')
        {
            pos += 5;
            let mut got_pragma = false;
            let mut need_pragma: Option<bool> = None;
            let mut charset: Option<&'static Encoding> = None;
            let mut seen_http_equiv = false;
            let mut seen_content = false;
            let mut seen_charset = false;

            while let Some((name, value)) = next_meta_attribute(head, &mut pos) {
                if name.eq_ignore_ascii_case(b"http-equiv") {
                    if !seen_http_equiv {
                        seen_http_equiv = true;
                        if value.eq_ignore_ascii_case(b"content-type") {
                            got_pragma = true;
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"content") {
                    if !seen_content {
                        seen_content = true;
                        if charset.is_none()
                            && let Some(enc) = extract_charset_from_content(value)
                        {
                            charset = Some(enc);
                            need_pragma = Some(true);
                        }
                    }
                } else if name.eq_ignore_ascii_case(b"charset") && !seen_charset {
                    seen_charset = true;
                    charset = Encoding::for_label_no_replacement(value);
                    need_pragma = Some(false);
                }
            }
            if pos < head.len() && head[pos] == b'>' {
                pos += 1;
            }
            if let (Some(requires_pragma), Some(enc)) = (need_pragma, charset)
                && (!requires_pragma || got_pragma)
            {
                return Some(remap_meta_encoding(enc));
            }
            continue;
        }
        match head.get(pos + 1) {
            Some(&b) if b.is_ascii_alphabetic() => {
                pos += 2;
                while pos < head.len()
                    && !is_html_whitespace(head[pos])
                    && head[pos] != b'/'
                    && head[pos] != b'>'
                {
                    pos += 1;
                }
                while next_meta_attribute(head, &mut pos).is_some() {}
                if pos < head.len() && head[pos] == b'>' {
                    pos += 1;
                }
            }
            Some(b'/') if head.get(pos + 2).is_some_and(u8::is_ascii_alphabetic) => {
                pos += 3;
                while pos < head.len()
                    && !is_html_whitespace(head[pos])
                    && head[pos] != b'/'
                    && head[pos] != b'>'
                {
                    pos += 1;
                }
                while next_meta_attribute(head, &mut pos).is_some() {}
                if pos < head.len() && head[pos] == b'>' {
                    pos += 1;
                }
            }
            Some(b'!' | b'/' | b'?') => {
                if let Some(rel_gt) = memchr(b'>', &head[pos + 2..]) {
                    pos += 2 + rel_gt + 1;
                } else {
                    break;
                }
            }
            _ => {
                pos += 1;
            }
        }
    }
    None
}

/// The whole document as text, for the lanes that render it (see
/// [`html_decoding`] for the tier ordering).
pub(crate) fn html_text(bytes: &[u8]) -> Cow<'_, str> {
    match html_decoding(bytes) {
        HtmlDecoding::Borrowed(text) => Cow::Borrowed(text),
        HtmlDecoding::Transcoded(encoding, body) => encoding.decode_without_bom_handling(body).0,
    }
}

/// The HTML lane's single-source-of-truth encoding decision (also shared by
/// `msg_impl` for absent-codepage `PR_HTML` bodies via [`html_text`]),
/// separated from decoding so the title scanner can stop as soon as the title
/// scan has its answer instead of transcoding a body it never reads:
///
/// 1. **BOM sniffing** (`Encoding::for_bom` for UTF-8, UTF-16LE, UTF-16BE):
///    strips the BOM and overrides any conflicting `<meta>` declaration.
/// 2. **Bounded WHATWG `<meta>` prescan** (first 1,024 bytes): recognizes
///    `<meta charset>` and `<meta http-equiv="content-type" content="...; charset=...">`,
///    ignores `REPLACEMENT` encodings, and applies WHATWG remapping
///    (UTF-16 → UTF-8, `x-user-defined` → Windows-1252).
/// 3. **Full-input valid UTF-8 fast path**: zero-copy `Cow::Borrowed` when
///    the bytes are already valid UTF-8.
/// 4. **Bounded `chardetng` fallback** (only when UTF-8 validation failed):
///    feeds up to 64 KiB starting two bytes before the first non-ASCII byte
///    with `Utf8Detection::Allow` and `Iso2022JpDetection::Deny`. The selected
///    encoding decodes lossily (`U+FFFD`), either whole or streamed by the caller.
pub(crate) enum HtmlDecoding<'a> {
    /// The bytes already are the document text: valid UTF-8 after any BOM the
    /// lane strips.
    Borrowed(&'a str),
    /// The bytes are in `encoding`, which the caller decodes (all at once, or
    /// in bounded slices) from `body` (the bytes after any BOM).
    Transcoded(&'static Encoding, &'a [u8]),
}

pub(crate) fn html_decoding(bytes: &[u8]) -> HtmlDecoding<'_> {
    if let Some((encoding, bom_len)) = Encoding::for_bom(bytes) {
        return decoding_for(encoding, &bytes[bom_len..]);
    }
    if let Some(encoding) = prescan_meta_charset(bytes) {
        return decoding_for(encoding, bytes);
    }
    if let Ok(text) = std::str::from_utf8(bytes) {
        return HtmlDecoding::Borrowed(text);
    }
    let first_non_ascii = bytes.iter().position(|&b| b >= 0x80).unwrap_or(0);
    let start = first_non_ascii.saturating_sub(2);
    let end = bytes
        .len()
        .min(start.saturating_add(HTML_CHARDET_SAMPLE_BYTES));
    // WHATWG browser-oriented policy: deny ISO-2022-JP so ESC sequences in
    // HTML never trigger stateful shift decoding (unlike `encoding_impl::detect`,
    // which uses `Allow` for general-purpose text files).
    // `last` is only true when the window reaches the real end of the input:
    // chardetng finalizes a `last = true` feed as EOF, and a window truncated
    // at the cap would flush a dangling multi-byte lead byte as malformed,
    // disqualifying the true codec (see chardetng's `feed` contract).
    let last = end == bytes.len();
    let mut detector = EncodingDetector::new(Iso2022JpDetection::Deny);
    detector.feed(&bytes[start..end], last);
    let guessed = detector.guess(None, Utf8Detection::Allow);
    decoding_for(guessed, bytes)
}

/// `body` under the selected `encoding`: borrowed when it is UTF-8 the lane can
/// scan directly, otherwise transcoded (invalid UTF-8 included: the selected
/// encoding replaces it with U+FFFD, as it always has).
fn decoding_for<'a>(encoding: &'static Encoding, body: &'a [u8]) -> HtmlDecoding<'a> {
    if encoding == encoding_rs::UTF_8
        && let Ok(text) = std::str::from_utf8(body)
    {
        return HtmlDecoding::Borrowed(text);
    }
    HtmlDecoding::Transcoded(encoding, body)
}
