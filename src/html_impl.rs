//! CPython-parity HTML entity unescaping: the pure-Rust core of
//! `tors.html_unescape`.
//!
//! The algorithm is a port of CPython's `html.unescape` (Lib/html/__init__.py):
//! the `_charref` regex `&(#[0-9]+;?|#[xX][0-9a-fA-F]+;?|[^\t\n\f <&#;]{1,32};?)`
//! as a single left-to-right scan, plus `_replace_charref`'s classification:
//! exact-table lookup for named refs with the longest-matching-prefix fallback
//! (prefix lengths 2..len-1, remainder verbatim), and for numeric refs the
//! invalid-charref remap first, then the surrogate/range guard to U+FFFD, then
//! the invalid-codepoint set to the empty string, else the codepoint. Both the
//! named table and the two numeric sets are the generated data in
//! `html_table.rs`, taken from the same interpreter the Python-side contract
//! gate (tests/test_html_unescape.py) verifies against per CI leg.
//!
//! The integer string conversion limit (backported to 3.10.7+ as part of the
//! CVE-2020-10735 fix, and in 3.11+ as `sys.get_int_max_str_digits()`,
//! default 4300): `_replace_charref`'s `int()` raises a `ValueError` for a
//! decimal ref whose digit run exceeds the limit: before any classification.
//! `unescape_checked` replicates that: the limit is a per-call parameter the
//! pyo3 layer reads from the running interpreter under the GIL (a Python call
//! per ref would be a real cost on entity-dense text; per call it is
//! µs-scale), over-long decimal runs raise [`IntMaxStrDigits`] (counting the
//! run's full length, leading zeros included, exactly CPython's count), and
//! hex refs are exempt (base 16 is a power of two; the limit applies only to
//! non-power-of-two bases; measured on 3.12.7 and 3.13.14,
//! arbitrarily long hex refs still classify). `None` is the no-limit spelling: 3.10.0–3.10.6
//! (the last legs without `sys.get_int_max_str_digits`; 3.10.7+ do have the
//! limit and the attribute, so tors enforces it there too) and a
//! `sys.set_int_max_str_digits(0)`-disabled limit both map to it, matching
//! the running stdlib exactly. The message's wording is version-dependent:
//! 3.12+ and late 3.11.x say "Exceeds the limit (4300 digits) for integer
//! string conversion: value has 4301 digits; ..." while 3.10.7–3.11.x say
//! "Exceeds the limit (4300) for integer string conversion: ..." (no
//! "digits" after the limit), which is why the pyo3 layer does not format
//! the message itself: it replays the interpreter's own `int()` over the
//! error's [`IntMaxStrDigits::digit_run`] and raises the very `ValueError`
//! that returns, exact on every interpreter; `IntMaxStrDigits::message()` is
//! only the fallback for when the replay cannot run.
//!
//! Crate decision, measured (the same gate, pre-implementation, over 4505
//! oracle cases): `htmlescape` 0.3.6 fails 3609 (incomplete table, hard
//! errors on legacy without-semicolon refs); `html_escape` 0.2 fails 1495
//! (without-semicolon refs left verbatim, multi-char values truncated:
//! `&acE;` loses its combining U+0333, and WHATWG numeric semantics where
//! CPython's differ). Neither achieves parity, hence this port.
//!
//! Pure Rust, no pyo3 types: the pyo3 wrapper in `src/py/html.rs` adds only the
//! argument borrow, the per-call limit read, and return marshalling (see the
//! crate GIL model there); the criterion bench drives this path directly.
//!
//! The module also carries the shared low-level tag scanner (`scan_tag`,
//! reused by `documents_impl`) and, under `normalize`, `tors.strip_html_tags`:
//! a single-pass plain-text extraction that deletes tags, comments,
//! declarations, and the subtrees of selected elements, then optionally runs
//! the entity pass above and collapses whitespace runs. It is not a
//! sanitizer: the tag scan runs before the entity decode, so an
//! entity-encoded tag (`&lt;script&gt;`) decodes to literal markup in the
//! output. The tag scanner is hand-rolled so the base `normalize` surface
//! needs no HTML engine; `html5ever` is optional under `documents`. Callers
//! that need full HTML5 tree construction and layout-aware extraction belong
//! on `tors.documents`.

use std::borrow::Cow;

use memchr::memchr;

use crate::html_table::{HTML5_ENTITIES, INVALID_CHARREFS, INVALID_CODEPOINTS};

#[cfg(any(feature = "normalize", feature = "documents"))]
use memchr::memchr2;
#[cfg(feature = "normalize")]
use memchr::memmem;
#[cfg(feature = "normalize")]
use std::cmp::Ordering;

/// The one error `unescape_checked` can raise: a decimal numeric reference
/// whose digit run exceeds the integer string conversion limit in force for
/// this call. Carries the limit plus the offending digit run itself.
///
/// The run can be arbitrarily long (attacker input): carrying it is one
/// O(run) copy on the error path only, linear, the same order as the input
/// the caller already supplied, and CPython's own `html.unescape`
/// materializes the same run inside `int()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IntMaxStrDigits {
    /// The limit in force (read from the running interpreter by the pyo3
    /// layer, once per call).
    pub limit: usize,
    /// The offending digit run, verbatim (ASCII digits): the payload the
    /// pyo3 layer replays through the running interpreter's `int()` to
    /// raise that interpreter's exact ValueError.
    pub digit_run: String,
}

impl IntMaxStrDigits {
    /// The run's full length: leading zeros included, exactly CPython's
    /// count. The run is pure ASCII digits, so its byte length is its char
    /// length.
    pub fn digits(&self) -> usize {
        self.digit_run.len()
    }

    /// The fallback message: the 3.12+/late-3.11 wording of the `ValueError`
    /// CPython's `int()` raises (the shape measured on 3.12.7 and 3.13.14,
    /// identical). Used only when the pyo3 layer's `int()` replay of
    /// [`Self::digit_run`] cannot run: e.g. the limit was disabled
    /// concurrently mid-call and `int()` unexpectedly succeeds; the primary
    /// path raises the interpreter's own exact `ValueError` verbatim.
    pub fn message(&self) -> String {
        format!(
            "Exceeds the limit ({} digits) for integer string conversion: \
             value has {} digits; use sys.set_int_max_str_digits() to increase the limit",
            self.limit,
            self.digits()
        )
    }
}

/// The name-character exclusion set of the `_charref` regex's third
/// alternative: a name is up to 32 chars of anything except these (note \r is
/// not excluded: it is a name char, matching the regex).
pub(crate) fn is_name_char(c: char) -> bool {
    !matches!(c, '\t' | '\n' | '\u{c}' | ' ' | '<' | '&' | '#' | ';')
}

/// Exact key lookup in the sorted table.
fn lookup_entity(key: &str) -> Option<&'static str> {
    HTML5_ENTITIES
        .binary_search_by(|probe| probe.0.cmp(key))
        .ok()
        .map(|index| HTML5_ENTITIES[index].1)
}

/// `_replace_charref`'s numeric classification: invalid-charref remap first,
/// then surrogate/out-of-range to U+FFFD, then invalid-codepoint to "", else
/// the codepoint itself. `num` may exceed U+10FFFF (the parse saturates
/// there); such values always classify to U+FFFD.
#[cfg(feature = "documents")]
pub(crate) fn classify_numeric_reference(num: u64) -> String {
    classify_numeric(num)
}

fn classify_numeric(num: u64) -> String {
    if let Ok(cp) = u32::try_from(num)
        && let Ok(index) = INVALID_CHARREFS.binary_search_by_key(&cp, |&(k, _)| k)
    {
        return INVALID_CHARREFS[index].1.to_string();
    }
    if (0xD800..=0xDFFF).contains(&num) || num > 0x10FFFF {
        return "\u{fffd}".to_string();
    }
    let cp = num as u32;
    if INVALID_CODEPOINTS.binary_search(&cp).is_ok() {
        return String::new();
    }
    // cp is a valid scalar value here: not a surrogate, not above U+10FFFF.
    char::from_u32(cp)
        .expect("classified codepoint is a valid scalar")
        .to_string()
}

/// Parse a digit run in `base`, stopping early once the value provably
/// classifies as out-of-range (it only grows, and every invalid-charref key
/// is far below U+10FFFF); exact for classification, immune to overflow on
/// arbitrarily long digit runs.
fn parse_saturating(digits: &str, base: u64) -> u64 {
    let mut value: u64 = 0;
    for digit in digits.chars() {
        let d = u64::from(
            digit
                .to_digit(base as u32)
                .expect("scan already validated the digit"),
        );
        value = value * base + d;
        if value > 0x10FFFF {
            return value;
        }
    }
    value
}

/// One matched reference after a `&`: how many bytes of `rest` the group
/// consumed, and what it replaces to. `None` = no match at this position
/// (the `&` is emitted verbatim and the scan resumes one char later, exactly
/// as `re.sub` advances past a failed match attempt). `Err` = a decimal
/// numeric ref whose digit run exceeds the per-call limit (the integer
/// string conversion limit, 3.10.7+: raised before any classification; see
/// the module docs).
///
/// This is the `_charref` regex's alternation in scan form: the numeric
/// alternatives first (`#[0-9]+;?` and `#[xX][0-9a-fA-F]+;?`: the decimal
/// class gives up at the first non-digit, which is the "&#10FFFF;" quirk),
/// then the name class (`[^\t\n\f <&#;]{1,32};?`, up to 32 chars, `\r`
/// included as a name char, non-ASCII included).
fn try_match_ref(
    rest: &str,
    max_decimal_digits: Option<usize>,
) -> Result<Option<(usize, String)>, IntMaxStrDigits> {
    let bytes = rest.as_bytes();
    let Some(&first) = bytes.first() else {
        return Ok(None); // a '&' at end of input: nothing to match
    };
    if first == b'#' {
        let Some(&second) = bytes.get(1) else {
            return Ok(None); // a bare "&#": neither numeric alternative matches
        };
        // Hex needs at least one hex digit after the x/X marker; decimal
        // starts right after '#'. No digits → the numeric alternatives fail
        // and '#' cannot start a name: no match at all ("&#;", "&#x;").
        let (base, digits_at): (u64, usize) = if second == b'x' || second == b'X' {
            (16, 2)
        } else {
            (10, 1)
        };
        let digits_len = rest[digits_at..]
            .chars()
            .take_while(|&c| c.is_digit(base as u32))
            .map(char::len_utf8)
            .sum::<usize>();
        if digits_len == 0 {
            return Ok(None);
        }
        let digits = &rest[digits_at..digits_at + digits_len];
        // The integer string conversion limit (3.10.7+/3.11+), raised before
        // any classification (`int()` runs first in `_replace_charref`, so
        // neither the remap nor the range guard can rescue the value).
        // Decimal only: base 16 is a power of two and the limit applies to
        // non-power-of-two bases alone (measured; see the module docs). The
        // count is the run's full length: leading zeros included, exactly
        // CPython's count (measured: a run of 4800 zeros reports 4800). The
        // error carries the run verbatim so the pyo3 layer can replay the
        // running interpreter's own `int()` over it (see the struct docs).
        if base == 10
            && let Some(limit) = max_decimal_digits
            && digits_len > limit
        {
            return Err(IntMaxStrDigits {
                limit,
                digit_run: digits.to_string(),
            });
        }
        let mut consumed = digits_at + digits_len;
        if bytes.get(consumed) == Some(&b';') {
            consumed += 1;
        }
        let num = parse_saturating(digits, base);
        return Ok(Some((consumed, classify_numeric(num))));
    }

    // Named reference: up to 32 name chars, then an optional ';'.
    let mut name_end = 0;
    let mut name_chars = 0;
    for (index, c) in rest.char_indices() {
        if name_chars == 32 || !is_name_char(c) {
            break;
        }
        name_chars += 1;
        name_end = index + c.len_utf8();
    }
    if name_chars == 0 {
        return Ok(None);
    }
    let mut group_end = name_end;
    if bytes.get(name_end) == Some(&b';') {
        group_end += 1;
    }
    let group = &rest[..group_end];
    if let Some(value) = lookup_entity(group) {
        return Ok(Some((group_end, value.to_string())));
    }

    // Longest matching prefix, exactly Python's `for x in range(len(s)-1, 1,
    // -1)`: prefix char lengths from char_len-1 down to 2 (the full group
    // was just tried; length-1 prefixes are never tried: no 1-char keys
    // exist), remainder verbatim. No hit at all → '&' + group verbatim.
    // Enumerated as one reverse pass over the char boundaries, with no Vec
    // collected per failed exact lookup: walking the boundaries backwards,
    // item i's byte index is the end of the prefix of char length
    // char_len-1-i, so the candidates appear longest-first with no
    // intermediate collection.
    let char_len = group.chars().count();
    if char_len >= 2 {
        for (i, (end, _)) in group.char_indices().rev().enumerate() {
            let prefix_len = char_len - 1 - i;
            if prefix_len < 2 {
                break;
            }
            if let Some(value) = lookup_entity(&group[..end]) {
                return Ok(Some((group_end, format!("{value}{}", &group[end..]))));
            }
        }
    }
    Ok(Some((group_end, format!("&{group}"))))
}

/// `html.unescape(text)`: see the module docs. Borrowed when the unescape
/// changes nothing: no `&` at all (CPython's own early bail), or ampersands
/// that all fail to decode (failed refs, bare `&`, degenerate shapes: the
/// rebuilt output equals the input byte-for-byte, so the input comes back
/// instead of a marshalled copy). A scanned rebuild otherwise.
///
/// The no-`&` bail is memchr (SIMD: measured 0.107ms vs 0.404ms for the
/// slice `contains` it replaced, and vs 2.394ms for a manual byte loop, on
/// 12 MiB prose; the no-amp bench cell measured 481µs -> 99µs end-to-end).
/// The between-entity hop stays a plain byte loop: on the
/// dense entities corpus the gaps average ~14 bytes, and a measured A/B
/// (criterion, same box) showed memchr's per-call setup on slices that
/// short costs ~5% of the whole unescape: the conversion does not move
/// the needle where the needle is dense, only where it is absent or rare.
///
/// The no-limit spelling (the 3.10.0–3.10.6 / disabled-limit semantics) delegates to
/// [`unescape_checked`] with `None`, where the only error class is
/// unreachable: benches and crate tests drive this path; the pyo3 layer
/// calls the checked spelling with the running interpreter's limit.
pub fn unescape(text: &str) -> Cow<'_, str> {
    unescape_checked(text, None).expect("no limit set: the only error class is unreachable")
}

/// The limit-aware spelling the pyo3 layer calls: `max_decimal_digits` is the
/// running interpreter's `sys.get_int_max_str_digits()` (read once per call
/// under the GIL by the wrapper), where `None` means no limit: 3.10.0–3.10.6
/// (the legs without the attribute), or a
/// `sys.set_int_max_str_digits(0)`-disabled limit. Every other behavior
/// is [`unescape`]'s.
pub fn unescape_checked(
    text: &str,
    max_decimal_digits: Option<usize>,
) -> Result<Cow<'_, str>, IntMaxStrDigits> {
    let bytes = text.as_bytes();
    if memchr(b'&', bytes).is_none() {
        return Ok(Cow::Borrowed(text));
    }

    let mut out = String::with_capacity(text.len());
    let mut last_emit = 0;
    let mut search_from = 0;
    while let Some(offset) = bytes[search_from..].iter().position(|&b| b == b'&') {
        let amp = search_from + offset;
        // amp+1 is a char boundary (just after an ASCII '&').
        match try_match_ref(&text[amp + 1..], max_decimal_digits)? {
            Some((consumed, replacement)) => {
                out.push_str(&text[last_emit..amp]);
                out.push_str(&replacement);
                search_from = amp + 1 + consumed;
                last_emit = search_from;
            }
            None => {
                search_from = amp + 1;
            }
        }
    }
    out.push_str(&text[last_emit..]);
    if out == text {
        Ok(Cow::Borrowed(text))
    } else {
        Ok(Cow::Owned(out))
    }
}

// --- the shared tag scanner -------------------------------------------

/// One tag token's byte geometry: where its name sits and where the tag
/// ends. Produced by [`scan_tag`] for both the strip scan and
/// `documents_impl`'s markup scans.
pub(crate) struct ScannedTag {
    /// First name byte (just after `<` or `</`).
    pub(crate) name_start: usize,
    /// One past the last name byte.
    pub(crate) name_end: usize,
    /// One past the closing `>`.
    pub(crate) end: usize,
    /// Whether the tokenizer acknowledged a self-closing slash: a `/`
    /// immediately before the closing `>`, never one inside a quoted or
    /// unquoted attribute value.
    pub(crate) self_closing: bool,
}

/// Scan the tag starting at `lt`'s `<`, honouring quoted attribute values: a
/// `>` inside `"…"`/`'…'` does not close the tag. Quotes open a value only
/// immediately after `=` (plus optional whitespace); in a tag or attribute
/// name, or in an unquoted value, they are parse-error text and do not hide a
/// later `>`. `None` = EOF before the tag closed (the HTML parser drops the
/// unterminated tag, so no element follows from it).
///
/// Quoted values are skipped with `memchr`, so a long or adversarial
/// attribute value costs one scan, not one state transition per byte. This is
/// the state machine `documents_impl` used before the shared lift;
/// `strip_markup` keeps its own EOF policy on top.
pub(crate) fn scan_tag(bytes: &[u8], lt: usize) -> Option<ScannedTag> {
    #[derive(Clone, Copy)]
    enum State {
        TagName,
        BeforeAttributeName,
        AttributeName,
        AfterAttributeName,
        BeforeAttributeValue,
        UnquotedAttributeValue,
        AfterQuotedAttributeValue,
        SelfClosing,
    }

    // An end tag's opening slash is markup, not a self-closing marker;
    // start its name scan after that byte so `=` stays in the name.
    let start = lt + 1 + usize::from(bytes.get(lt + 1) == Some(&b'/'));
    let mut state = State::TagName;
    let mut name_end = start;
    let mut at = start;
    loop {
        let byte = *bytes.get(at)?;
        if byte == b'>' {
            if matches!(state, State::TagName) {
                name_end = at;
            }
            return Some(ScannedTag {
                name_start: start,
                name_end,
                end: at + 1,
                self_closing: matches!(state, State::SelfClosing),
            });
        }
        state = match state {
            State::TagName => match byte {
                _ if byte.is_ascii_whitespace() => {
                    name_end = at;
                    State::BeforeAttributeName
                }
                b'/' => {
                    name_end = at;
                    State::SelfClosing
                }
                _ => State::TagName,
            },
            State::BeforeAttributeName => match byte {
                _ if byte.is_ascii_whitespace() => State::BeforeAttributeName,
                b'/' => State::SelfClosing,
                _ => State::AttributeName,
            },
            State::AttributeName => match byte {
                _ if byte.is_ascii_whitespace() => State::AfterAttributeName,
                b'/' => State::SelfClosing,
                b'=' => State::BeforeAttributeValue,
                _ => State::AttributeName,
            },
            State::AfterAttributeName => match byte {
                _ if byte.is_ascii_whitespace() => State::AfterAttributeName,
                b'/' => State::SelfClosing,
                b'=' => State::BeforeAttributeValue,
                _ => State::AttributeName,
            },
            State::BeforeAttributeValue => match byte {
                _ if byte.is_ascii_whitespace() => State::BeforeAttributeValue,
                b'"' | b'\'' => {
                    at += 1 + memchr(byte, bytes.get(at + 1..)?)?;
                    State::AfterQuotedAttributeValue
                }
                _ => State::UnquotedAttributeValue,
            },
            State::UnquotedAttributeValue => {
                if byte.is_ascii_whitespace() {
                    State::BeforeAttributeName
                } else {
                    State::UnquotedAttributeValue
                }
            }
            State::AfterQuotedAttributeValue => match byte {
                _ if byte.is_ascii_whitespace() => State::BeforeAttributeName,
                b'/' => State::SelfClosing,
                _ => State::AttributeName,
            },
            State::SelfClosing => match byte {
                _ if byte.is_ascii_whitespace() => State::BeforeAttributeName,
                b'/' => State::SelfClosing,
                _ => State::AttributeName,
            },
        };
        at += 1;
    }
}

// --- strip_html_tags ---------------------------------------------------

/// The default `drop_elements` set: the elements whose content is script,
/// styling, or non-prose, so a plain-text extraction deletes the subtree.
/// Sorted for binary search.
#[cfg(feature = "normalize")]
pub const DEFAULT_DROP_ELEMENTS: [&str; 5] = ["noscript", "script", "style", "svg", "template"];

/// The cap on [`StripHtmlOptions::drop_elements`] entries, the same bound
/// `tors.documents` puts on `exclude_tags=`.
#[cfg(feature = "normalize")]
pub const MAX_DROP_ELEMENTS: usize = 256;

/// What to insert between two surviving text spans that a deleted markup span
/// separates. The default, [`TagSeparator::None`], is the plain concatenation
/// `strip_html_tags` has always produced.
#[cfg(feature = "normalize")]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum TagSeparator {
    /// No separator: adjacent surviving spans concatenate.
    #[default]
    None,
    /// One ASCII space between surviving spans.
    Space,
    /// One newline between surviving spans.
    Newline,
}

#[cfg(feature = "normalize")]
impl TagSeparator {
    /// The bytes to insert (empty for [`TagSeparator::None`]): at most one
    /// byte, so a deletion of the shortest markup span (two bytes) still
    /// shrinks the text.
    fn as_str(self) -> &'static str {
        match self {
            Self::None => "",
            Self::Space => " ",
            Self::Newline => "\n",
        }
    }
}

/// The knobs of [`strip_html_tags_with_options`]. The default is
/// [`strip_html_tags`]'s shape: drop [`DEFAULT_DROP_ELEMENTS`], unescape once,
/// keep whitespace as written, insert no separator. Construct it with
/// [`Default`] and override the fields (the struct is non-exhaustive, so
/// external code cannot build it with a literal).
#[cfg(feature = "normalize")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct StripHtmlOptions<'a> {
    /// `None` drops [`DEFAULT_DROP_ELEMENTS`] without allocating or walking a
    /// Python sequence; `Some(&[])` strips tags but keeps every element body;
    /// a non-empty slice replaces (never extends) the default set.
    pub drop_elements: Option<&'a [&'a str]>,
    /// Run [`unescape`] once over the surviving text.
    pub unescape: bool,
    /// Collapse every run of CPython whitespace to one ASCII space, with no
    /// implicit trim.
    pub collapse_whitespace: bool,
    /// Insert this separator once between two surviving text spans that a
    /// deleted tag, comment, declaration, or dropped subtree separates. Never
    /// leading or trailing, and adjacent deletions coalesce into one
    /// separator.
    pub tag_separator: TagSeparator,
}

#[cfg(feature = "normalize")]
impl Default for StripHtmlOptions<'_> {
    fn default() -> Self {
        Self {
            drop_elements: None,
            unescape: true,
            collapse_whitespace: false,
            tag_separator: TagSeparator::None,
        }
    }
}

/// A `drop_elements` slice the strip core refuses: more than
/// [`MAX_DROP_ELEMENTS`] names, or a name outside the bare HTML tag shape
/// (`^[A-Za-z][A-Za-z0-9-]*$`).
#[cfg(feature = "normalize")]
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum StripHtmlConfigError {
    /// The slice holds more names than [`MAX_DROP_ELEMENTS`].
    TooManyDropElements { limit: usize },
    /// The name at `index` is not a bare ASCII HTML tag name.
    InvalidDropElement { index: usize },
}

#[cfg(feature = "normalize")]
impl std::fmt::Display for StripHtmlConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooManyDropElements { limit } => {
                write!(f, "drop_elements holds more than {limit} names")
            }
            Self::InvalidDropElement { index } => write!(
                f,
                "drop_elements[{index}] is not a bare ASCII HTML tag name"
            ),
        }
    }
}

#[cfg(feature = "normalize")]
impl std::error::Error for StripHtmlConfigError {}

/// Whether `name` is one bare HTML tag name: ASCII letters, digits, or `-`,
/// starting with a letter. Custom elements (`my-widget`) are included on
/// purpose; the vocabulary is the document's, not a fixed list.
#[cfg(feature = "normalize")]
pub(crate) fn is_valid_drop_element_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    matches!(bytes.next(), Some(first) if first.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
}

/// The validated `drop_elements` shape the scanner consults.
#[cfg(feature = "normalize")]
#[derive(Debug)]
pub(crate) enum DropElementSet {
    /// [`DEFAULT_DROP_ELEMENTS`], no allocation.
    Default,
    /// No element body is dropped; tags and comments are still stripped.
    Empty,
    /// Sorted, deduped, ASCII-lowercased names.
    Custom(Vec<String>),
}

#[cfg(feature = "normalize")]
impl DropElementSet {
    /// Validate a public `drop_elements` slice and normalise it.
    pub(crate) fn from_options(
        drop_elements: Option<&[&str]>,
    ) -> Result<Self, StripHtmlConfigError> {
        let Some(names) = drop_elements else {
            return Ok(Self::Default);
        };
        if names.len() > MAX_DROP_ELEMENTS {
            return Err(StripHtmlConfigError::TooManyDropElements {
                limit: MAX_DROP_ELEMENTS,
            });
        }
        for (index, name) in names.iter().enumerate() {
            if !is_valid_drop_element_name(name) {
                return Err(StripHtmlConfigError::InvalidDropElement { index });
            }
        }
        Ok(Self::custom(
            names.iter().map(|name| (*name).to_owned()).collect(),
        ))
    }

    /// Normalise already-validated names (the pyo3 boundary validates them
    /// with its own Python-facing error messages) into the binary-search set.
    pub(crate) fn custom(names: Vec<String>) -> Self {
        if names.is_empty() {
            return Self::Empty;
        }
        let mut names: Vec<String> = names
            .into_iter()
            .map(|name| name.to_ascii_lowercase())
            .collect();
        names.sort_unstable();
        names.dedup();
        Self::Custom(names)
    }

    /// Whether the source tag name (verbatim bytes) is in the drop set, ASCII
    /// case-insensitively: at most `log2(256) = 8` comparisons, and no
    /// per-tag allocation.
    fn matches(&self, name: &[u8]) -> bool {
        match self {
            Self::Default => DEFAULT_DROP_ELEMENTS
                .binary_search_by(|probe| ascii_case_cmp(probe.as_bytes(), name))
                .is_ok(),
            Self::Empty => false,
            Self::Custom(names) => names
                .binary_search_by(|probe| ascii_case_cmp(probe.as_bytes(), name))
                .is_ok(),
        }
    }
}

/// Byte-order ASCII case-insensitive comparison, for the sorted ground-truth
/// sets; the scanner only ever compares ASCII tag names.
#[cfg(feature = "normalize")]
fn ascii_case_cmp(a: &[u8], b: &[u8]) -> Ordering {
    a.iter()
        .map(u8::to_ascii_lowercase)
        .cmp(b.iter().map(u8::to_ascii_lowercase))
}

/// The 14 HTML void elements, sorted; a void element never opens a subtree, so
/// it is stripped as a tag even when named in `drop_elements`.
#[cfg(feature = "normalize")]
const VOID_ELEMENTS: [&[u8]; 14] = [
    b"area", b"base", b"br", b"col", b"embed", b"hr", b"img", b"input", b"link", b"meta", b"param",
    b"source", b"track", b"wbr",
];

/// `strip_html_tags(text)`: delete tags, comments, declarations, and the
/// subtrees of [`DEFAULT_DROP_ELEMENTS`], then unescape entities once.
///
/// Returns a borrow when the transform changes nothing (plain text, literal
/// `<` prose, an unmatched `<tag` tail at EOF, ampersands that do not decode).
/// An unclosed element in [`DEFAULT_DROP_ELEMENTS`] consumes the remainder of
/// the input.
#[cfg(feature = "normalize")]
#[must_use]
pub fn strip_html_tags(text: &str) -> Cow<'_, str> {
    strip_html_tags_with_options(text, StripHtmlOptions::default())
        .expect("the default option set is valid by construction")
}

/// `strip_html_tags(text, ...)` with explicit options. The error is a
/// malformed `drop_elements` slice, reported before any scanning starts.
/// An unclosed element in `drop_elements` consumes the remainder of the input.
#[cfg(feature = "normalize")]
pub fn strip_html_tags_with_options<'a>(
    text: &'a str,
    options: StripHtmlOptions<'_>,
) -> Result<Cow<'a, str>, StripHtmlConfigError> {
    let drop = DropElementSet::from_options(options.drop_elements)?;
    Ok(strip_html_tags_core(
        text,
        &drop,
        options.unescape,
        options.collapse_whitespace,
        options.tag_separator,
        None,
    )
    .expect("no decimal limit set: the only error class is unreachable"))
}

/// The pyo3 layer's spelling: validated drop set plus the running
/// interpreter's `sys.get_int_max_str_digits()`. Only the entity pass can
/// fail, and only through the same [`IntMaxStrDigits`] contract
/// [`unescape_checked`] carries.
#[cfg(feature = "python")]
pub(crate) fn strip_html_tags_prepared<'a>(
    text: &'a str,
    drop: &DropElementSet,
    unescape: bool,
    collapse_whitespace: bool,
    tag_separator: TagSeparator,
    max_decimal_digits: Option<usize>,
) -> Result<Cow<'a, str>, IntMaxStrDigits> {
    strip_html_tags_core(
        text,
        drop,
        unescape,
        collapse_whitespace,
        tag_separator,
        max_decimal_digits,
    )
}

/// The fixed three-stage pipeline: strip, optionally unescape, optionally
/// collapse. Stage 2 preserves stage 1's borrowed/owned state when it borrows;
/// stage 3 does the same. A final byte-identical comparison restores the
/// borrow, so `strip_html_tags(s) is s` exactly when the value is unchanged.
#[cfg(feature = "normalize")]
fn strip_html_tags_core<'a>(
    text: &'a str,
    drop: &DropElementSet,
    unescape: bool,
    collapse_whitespace: bool,
    tag_separator: TagSeparator,
    max_decimal_digits: Option<usize>,
) -> Result<Cow<'a, str>, IntMaxStrDigits> {
    let mut current = strip_tags_only(text, drop, tag_separator);
    if unescape {
        current = match unescape_checked(&current, max_decimal_digits)? {
            Cow::Borrowed(_) => current,
            Cow::Owned(out) => Cow::Owned(out),
        };
    }
    if collapse_whitespace {
        current = match crate::char_class_impl::collapse_whitespace_runs_cow(&current) {
            Cow::Borrowed(_) => current,
            Cow::Owned(out) => Cow::Owned(out),
        };
    }
    if let Cow::Owned(ref out) = current
        && out.len() == text.len()
        && out == text
    {
        return Ok(Cow::Borrowed(text));
    }
    Ok(current)
}

/// What one `<` turned out to be.
#[cfg(feature = "normalize")]
enum MarkupAt {
    /// A deleted span: `[lt..end)`.
    Tag { end: usize },
    /// A literal `<`; resume at `lt + 1`.
    Literal,
    /// An unterminated tag consuming the rest of the input: emit it literally
    /// and finish. Rescanning the tail would be both wrong and quadratic.
    Unterminated,
}

/// Stage 1's output buffer: the surviving text spans, in order, with the
/// separator inserted once between two non-empty spans that a deleted markup
/// span separates. `O(1)` state beyond the output itself, and the buffer is
/// allocated only once (on the first deletion or surviving span).
#[cfg(feature = "normalize")]
struct SpanJoiner<'separator> {
    separator: &'separator str,
    capacity: usize,
    out: Option<String>,
    has_emitted_text: bool,
    pending_separator: bool,
}

#[cfg(feature = "normalize")]
impl<'separator> SpanJoiner<'separator> {
    fn new(separator: &'separator str, capacity: usize) -> Self {
        Self {
            separator,
            capacity,
            out: None,
            has_emitted_text: false,
            pending_separator: false,
        }
    }

    /// Append one surviving span. An empty span (text between two adjacent
    /// deletions, or a document that starts with markup) leaves the pending
    /// flag alone, so a run of deletions coalesces into one separator and a
    /// deletion before the first surviving span never leads.
    fn push(&mut self, span: &str) {
        if span.is_empty() {
            return;
        }
        let out = self
            .out
            .get_or_insert_with(|| String::with_capacity(self.capacity));
        if self.pending_separator {
            out.push_str(self.separator);
        }
        out.push_str(span);
        self.has_emitted_text = true;
        self.pending_separator = false;
    }

    /// Record a deletion after the last surviving span: the next non-empty
    /// span is separated from it. A deletion with no surviving span yet
    /// allocates the buffer (the output is no longer a borrow) but leaves no
    /// pending separator.
    fn mark_deletion(&mut self) {
        self.out
            .get_or_insert_with(|| String::with_capacity(self.capacity));
        self.pending_separator = self.has_emitted_text;
    }

    /// Append the final span and return the output: the source borrow when no
    /// deletion occurred, the rebuilt buffer otherwise.
    fn into_cow<'text>(mut self, source: &'text str, tail: &'text str) -> Cow<'text, str> {
        if self.out.is_none() {
            return Cow::Borrowed(source);
        }
        self.push(tail);
        Cow::Owned(self.out.expect("a deletion allocated the buffer"))
    }
}

/// Stage 1: one strictly monotonic pass over `text`, deleting markup and drop
/// subtrees and joining the surviving spans with `separator`. No `Vec`, no
/// backtracking, no buffer until the first actual deletion; the scanner's own
/// state is `O(1)`.
#[cfg(feature = "normalize")]
fn strip_tags_only<'a>(
    text: &'a str,
    drop: &DropElementSet,
    separator: TagSeparator,
) -> Cow<'a, str> {
    let bytes = text.as_bytes();
    if memchr(b'<', bytes).is_none() {
        return Cow::Borrowed(text);
    }
    let mut joiner = SpanJoiner::new(separator.as_str(), text.len());
    let mut last_emit = 0usize;
    let mut pos = 0usize;
    while let Some(offset) = memchr(b'<', &bytes[pos..]) {
        let lt = pos + offset;
        match scan_markup_at(bytes, lt, drop) {
            MarkupAt::Tag { end } => {
                joiner.push(&text[last_emit..lt]);
                joiner.mark_deletion();
                last_emit = end;
                pos = end;
            }
            MarkupAt::Literal => pos = lt + 1,
            // The unterminated tail is literal text: the final span below
            // emits it and the pass ends.
            MarkupAt::Unterminated => break,
        }
    }
    joiner.into_cow(text, &text[last_emit..])
}

/// Dispatch on the byte after `<`.
#[cfg(feature = "normalize")]
fn scan_markup_at(bytes: &[u8], lt: usize, drop: &DropElementSet) -> MarkupAt {
    match bytes.get(lt + 1) {
        // A trailing `<` at EOF is text.
        None => MarkupAt::Literal,
        Some(b'!') => {
            if starts_with(bytes, lt + 2, b"--") {
                MarkupAt::Tag {
                    end: skip_comment(bytes, lt),
                }
            } else {
                MarkupAt::Tag {
                    end: skip_bogus(bytes, lt),
                }
            }
        }
        Some(b'?') => MarkupAt::Tag {
            end: skip_bogus(bytes, lt),
        },
        Some(b'/') => match bytes.get(lt + 2) {
            // A trailing `</` at EOF is text.
            None => MarkupAt::Literal,
            Some(b'>') => MarkupAt::Tag { end: lt + 3 },
            Some(byte) if byte.is_ascii_alphabetic() => scan_markup_at_end_tag(bytes, lt),
            Some(_) => MarkupAt::Literal,
        },
        Some(byte) if byte.is_ascii_alphabetic() => scan_markup_at_start_tag(bytes, lt, drop),
        Some(_) => MarkupAt::Literal,
    }
}

#[cfg(feature = "normalize")]
fn scan_markup_at_end_tag(bytes: &[u8], lt: usize) -> MarkupAt {
    match scan_tag(bytes, lt) {
        Some(tag) => MarkupAt::Tag { end: tag.end },
        None => MarkupAt::Unterminated,
    }
}

#[cfg(feature = "normalize")]
fn scan_markup_at_start_tag(bytes: &[u8], lt: usize, drop: &DropElementSet) -> MarkupAt {
    let Some(tag) = scan_tag(bytes, lt) else {
        return MarkupAt::Unterminated;
    };
    let name = &bytes[tag.name_start..tag.name_end];
    let end = if drop.matches(name) && !is_void_element(name) {
        skip_dropped_element(bytes, tag.end, name, tag.self_closing)
    } else {
        tag.end
    };
    MarkupAt::Tag { end }
}

/// The end of a dropped element's subtree: the position just past its closing
/// tag, or the end of the input when it never closes (fail closed: an
/// unterminated drop element swallows the rest, exactly like a browser's open
/// element).
#[cfg(feature = "normalize")]
fn skip_dropped_element(bytes: &[u8], from: usize, name: &[u8], self_closing: bool) -> usize {
    let foreign = name.eq_ignore_ascii_case(b"svg") || name.eq_ignore_ascii_case(b"math");
    if foreign && self_closing {
        return from;
    }
    if name.eq_ignore_ascii_case(b"script") {
        return skip_script_data(bytes, from).unwrap_or(bytes.len());
    }
    if name.eq_ignore_ascii_case(b"plaintext") {
        return bytes.len();
    }
    if is_raw_text_element(name) {
        return skip_raw_text(bytes, from, name).unwrap_or(bytes.len());
    }
    skip_drop_container(bytes, from, name, foreign)
}

/// `style|noscript|xmp|iframe|noembed|noframes|title|textarea`: non-nesting,
/// ignores `/>`, ends at `</name` followed by a tag-name boundary. Returns
/// `None` when the element is still open at EOF or its end tag is unfinished.
#[cfg(any(feature = "normalize", feature = "documents"))]
pub(crate) fn skip_raw_text(bytes: &[u8], from: usize, name: &[u8]) -> Option<usize> {
    let mut pos = from;
    while let Some(offset) = memchr(b'<', &bytes[pos..]) {
        let lt = pos + offset;
        if is_end_tag_for(bytes, lt, name) {
            return scan_tag(bytes, lt).map(|tag| tag.end);
        }
        pos = lt + 1;
    }
    None
}

/// `script`'s WHATWG script-data states (§13.2.5.17-29), simplified to the
/// three that decide where `</script>` closes: data, escaped (`<!--`), and
/// double escaped (a `<script` opener seen while escaped). Non-nesting: a
/// `<script` opener in plain data is text, and `/>` is ignored. Returns
/// `None` when the element is still open at EOF or its end tag is unfinished.
#[cfg(any(feature = "normalize", feature = "documents"))]
pub(crate) fn skip_script_data(bytes: &[u8], from: usize) -> Option<usize> {
    #[derive(Clone, Copy, PartialEq)]
    enum State {
        Data,
        Escaped,
        DoubleEscaped,
    }

    let mut state = State::Data;
    let mut pos = from;
    while let Some(offset) = memchr2(b'<', b'-', &bytes[pos..]) {
        let at = pos + offset;
        match bytes[at] {
            b'<' => match state {
                State::Data => {
                    if is_end_tag_for(bytes, at, b"script") {
                        return script_end(bytes, at);
                    }
                    if starts_with(bytes, at, b"<!--") {
                        // The escape starts in WHATWG's escaped-dash-dash
                        // state, so a `>` right after the entry dashes returns
                        // to plain data: `<!-->` and `<!--->` are immediate
                        // exits. Longer dash runs are caught by the `-->`
                        // hop in the Escaped arm.
                        match (bytes.get(at + 4), bytes.get(at + 5)) {
                            (Some(b'>'), _) => pos = at + 5,
                            (Some(b'-'), Some(b'>')) => pos = at + 6,
                            _ => {
                                state = State::Escaped;
                                pos = at + 4;
                            }
                        }
                    } else {
                        pos = at + 1;
                    }
                }
                State::Escaped => {
                    if is_end_tag_for(bytes, at, b"script") {
                        return script_end(bytes, at);
                    }
                    if is_start_tag_for(bytes, at, b"script") {
                        state = State::DoubleEscaped;
                        pos = at + 1 + b"script".len();
                    } else {
                        pos = at + 1;
                    }
                }
                State::DoubleEscaped => {
                    if is_end_tag_for(bytes, at, b"script") {
                        state = State::Escaped;
                        pos = at + 2 + b"script".len();
                    } else {
                        pos = at + 1;
                    }
                }
            },
            _ => {
                if state != State::Data && starts_with(bytes, at, b"-->") {
                    state = State::Data;
                    pos = at + 3;
                } else {
                    pos = at + 1;
                }
            }
        }
    }
    None
}

#[cfg(any(feature = "normalize", feature = "documents"))]
fn script_end(bytes: &[u8], lt: usize) -> Option<usize> {
    scan_tag(bytes, lt).map(|tag| tag.end)
}

/// A nestable container (`svg`, `template`, another non-void custom element):
/// count matching start tags, nested comments, foreign CDATA, and opaque inner
/// raw-text/script bodies until the depth returns to zero. `O(1)` space.
#[cfg(feature = "normalize")]
fn skip_drop_container(bytes: &[u8], from: usize, name: &[u8], foreign: bool) -> usize {
    let mut depth = 1usize;
    let mut pos = from;
    while let Some(offset) = memchr(b'<', &bytes[pos..]) {
        let at = pos + offset;
        match bytes.get(at + 1) {
            Some(b'!') => {
                if starts_with(bytes, at + 2, b"--") {
                    pos = skip_comment(bytes, at);
                } else if foreign && starts_with(bytes, at + 1, b"![CDATA[") {
                    pos = skip_cdata(bytes, at);
                } else {
                    pos = skip_bogus(bytes, at);
                }
            }
            Some(b'?') => pos = skip_bogus(bytes, at),
            Some(byte) if byte.is_ascii_alphabetic() || *byte == b'/' => {
                let Some(tag) = scan_tag(bytes, at) else {
                    return bytes.len();
                };
                let inner = &bytes[tag.name_start..tag.name_end];
                if inner.eq_ignore_ascii_case(name) {
                    if bytes[at + 1] == b'/' {
                        depth -= 1;
                        if depth == 0 {
                            return tag.end;
                        }
                    } else if !(foreign && tag.self_closing) {
                        depth = depth.saturating_add(1);
                    }
                } else if !foreign && bytes[at + 1] != b'/' {
                    // An inner script or raw-text body may contain a literal
                    // `</outer>`; skip it opaquely so it cannot close us.
                    if inner.eq_ignore_ascii_case(b"script") {
                        pos = skip_script_data(bytes, tag.end).unwrap_or(bytes.len());
                        continue;
                    }
                    if inner.eq_ignore_ascii_case(b"plaintext") {
                        return bytes.len();
                    }
                    if is_raw_text_element(inner) {
                        pos = skip_raw_text(bytes, tag.end, inner).unwrap_or(bytes.len());
                        continue;
                    }
                }
                pos = tag.end;
            }
            _ => pos = at + 1,
        }
    }
    bytes.len()
}

/// A WHATWG comment ending at `-->` or `--!>`, with the two abrupt closes
/// `<!-->` and `<!--->` recognised only immediately after `<!--` (which is
/// why `<!--!>` and `<!---!>` stay open, as the tokenizer has them). EOF
/// consumes to the end.
#[cfg(any(feature = "normalize", feature = "documents"))]
pub(crate) fn skip_comment(bytes: &[u8], lt: usize) -> usize {
    let start = lt + 4;
    match bytes.get(start) {
        Some(b'>') => return start + 1,
        Some(b'-') if bytes.get(start + 1) == Some(&b'>') => return start + 2,
        _ => {}
    }
    let mut pos = start;
    while let Some(offset) = memchr(b'-', &bytes[pos..]) {
        let at = pos + offset;
        if starts_with(bytes, at, b"-->") {
            return at + 3;
        }
        if starts_with(bytes, at, b"--!>") {
            return at + 4;
        }
        pos = at + 1;
    }
    bytes.len()
}

/// A bogus comment or declaration (`<!...`, `<?...`) ends at the first `>`,
/// or at EOF.
#[cfg(any(feature = "normalize", feature = "documents"))]
pub(crate) fn skip_bogus(bytes: &[u8], lt: usize) -> usize {
    match memchr(b'>', &bytes[lt + 2..]) {
        Some(offset) => lt + 2 + offset + 1,
        None => bytes.len(),
    }
}

/// A foreign element's `<![CDATA[ ... ]]>` section, opaque to tag scanning.
#[cfg(feature = "normalize")]
fn skip_cdata(bytes: &[u8], lt: usize) -> usize {
    let start = lt + b"<![CDATA[".len();
    match memmem::find(bytes.get(start..).unwrap_or_default(), b"]]>") {
        Some(offset) => start + offset + 3,
        None => bytes.len(),
    }
}

/// `<` followed by `/name` and a tag-name boundary (whitespace, `/`, `>`, or
/// EOF), ASCII case-insensitively.
#[cfg(any(feature = "normalize", feature = "documents"))]
fn is_end_tag_for(bytes: &[u8], lt: usize, name: &[u8]) -> bool {
    if bytes.get(lt) != Some(&b'<') || bytes.get(lt + 1) != Some(&b'/') {
        return false;
    }
    let name_at = lt + 2;
    let Some(candidate) = bytes.get(name_at..name_at.saturating_add(name.len())) else {
        return false;
    };
    candidate.eq_ignore_ascii_case(name) && is_tag_name_end(bytes, name_at + name.len())
}

/// `<` followed by `name` and a tag-name boundary (the start-tag twin of
/// [`is_end_tag_for`]).
#[cfg(any(feature = "normalize", feature = "documents"))]
fn is_start_tag_for(bytes: &[u8], lt: usize, name: &[u8]) -> bool {
    if bytes.get(lt) != Some(&b'<') {
        return false;
    }
    let name_at = lt + 1;
    let Some(candidate) = bytes.get(name_at..name_at.saturating_add(name.len())) else {
        return false;
    };
    candidate.eq_ignore_ascii_case(name) && is_tag_name_end(bytes, name_at + name.len())
}

/// Whether the byte at `at` (or EOF) ends a tag name: whitespace, `/`, `>`, or
/// end of input.
#[cfg(any(feature = "normalize", feature = "documents"))]
fn is_tag_name_end(bytes: &[u8], at: usize) -> bool {
    match bytes.get(at) {
        None => true,
        Some(byte) => byte.is_ascii_whitespace() || matches!(byte, b'/' | b'>'),
    }
}

#[cfg(feature = "normalize")]
fn is_void_element(name: &[u8]) -> bool {
    VOID_ELEMENTS
        .binary_search_by(|probe| ascii_case_cmp(probe, name))
        .is_ok()
}

#[cfg(feature = "normalize")]
fn is_raw_text_element(name: &[u8]) -> bool {
    const RAW_TEXT: [&[u8]; 8] = [
        b"style",
        b"noscript",
        b"xmp",
        b"iframe",
        b"noembed",
        b"noframes",
        b"title",
        b"textarea",
    ];
    RAW_TEXT
        .iter()
        .any(|probe| name.eq_ignore_ascii_case(probe))
}

#[cfg(any(feature = "normalize", feature = "documents"))]
fn starts_with(bytes: &[u8], at: usize, prefix: &[u8]) -> bool {
    bytes
        .get(at..at.saturating_add(prefix.len()))
        .is_some_and(|candidate| candidate == prefix)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_generated_table_lengths_match_the_header_counts() {
        // The crate-side half of the generated-table pin. The Python gate
        // verifies the forward direction only: every entry of the running
        // interpreter's tables decodes right, so a regenerated
        // src/html_table.rs carrying stale keys the interpreter no longer
        // has still passes it (the reverse-containment gap). These count
        // pins tie the file to the numbers in its own header, so a
        // regeneration against a changed interpreter table is visible even
        // without running Python. When a future Python changes the tables,
        // update these numbers together with
        // `make gen-html-table`, as one change.
        assert_eq!(HTML5_ENTITIES.len(), 2231);
        let with_semi = HTML5_ENTITIES
            .iter()
            .filter(|(key, _)| key.ends_with(';'))
            .count();
        assert_eq!(
            (with_semi, HTML5_ENTITIES.len() - with_semi),
            (2125, 106),
            "the with/without-semicolon split drifted from the header's numbers"
        );
        assert_eq!(INVALID_CHARREFS.len(), 34);
        assert_eq!(INVALID_CODEPOINTS.len(), 126);
    }

    #[test]
    fn the_full_table_round_trips_every_entity() {
        for (key, value) in HTML5_ENTITIES {
            let input = format!("&{key}");
            assert_eq!(unescape(&input).as_ref(), *value, "ref {input:?}");
        }
    }

    #[test]
    fn no_ampersand_is_a_zero_copy_borrow() {
        assert!(matches!(
            unescape("plain text"),
            Cow::Borrowed("plain text")
        ));
        assert!(matches!(unescape(""), Cow::Borrowed("")));
        assert!(matches!(unescape("\u{e9}\u{1f600}"), Cow::Borrowed(_)));
    }

    #[test]
    fn named_refs_with_and_without_semicolon_both_decode() {
        assert_eq!(unescape("&amp;").as_ref(), "&");
        assert_eq!(unescape("&amp").as_ref(), "&");
        assert_eq!(unescape("&AMP;").as_ref(), "&");
        assert_eq!(unescape("&AMP").as_ref(), "&");
        // Case-sensitive: no such key, no prefix hit.
        assert_eq!(unescape("&Amp;").as_ref(), "&Amp;");
    }

    #[test]
    fn longest_prefix_fallback_appends_the_remainder_verbatim() {
        assert_eq!(unescape("&notit;").as_ref(), "\u{ac}it;");
        assert_eq!(unescape("&notit").as_ref(), "\u{ac}it");
        assert_eq!(unescape("&ampx;").as_ref(), "&x;");
        assert_eq!(unescape("&amper;&amper;").as_ref(), "&er;&er;");
        // '&' terminates the name chars: only "am" is the group.
        assert_eq!(unescape("&am&amp").as_ref(), "&am&");
        // 'there4;' exists as a key; 'there4' does not and no prefix hits.
        assert_eq!(unescape("&there4;").as_ref(), "\u{2234}");
        assert_eq!(unescape("&there4").as_ref(), "&there4");
    }

    #[test]
    fn the_name_cap_is_32_chars() {
        let long = format!("&{}", "a".repeat(40));
        assert_eq!(unescape(&long).as_ref(), long.as_str());
        let capped = format!("&{};", "a".repeat(32));
        assert_eq!(unescape(&capped).as_ref(), capped.as_str());
    }

    #[test]
    fn numeric_refs_decode_in_every_spelling() {
        assert_eq!(unescape("&#65;").as_ref(), "A");
        assert_eq!(unescape("&#x41;").as_ref(), "A");
        assert_eq!(unescape("&#X41;").as_ref(), "A");
        assert_eq!(unescape("&#41").as_ref(), ")");
        assert_eq!(unescape("&#00000065;").as_ref(), "A");
        assert_eq!(unescape("&#x00000041;").as_ref(), "A");
        // U+10FFFF is a noncharacter (last two of the plane): Python maps it
        // to the empty string, not to the max scalar.
        assert_eq!(unescape("&#x10FFFF;").as_ref(), "");
    }

    #[test]
    fn numeric_classification_matches_cpython() {
        assert_eq!(unescape("&#128;").as_ref(), "\u{20ac}"); // Windows-1252 remap
        assert_eq!(unescape("&#0;").as_ref(), "\u{fffd}");
        assert_eq!(unescape("&#13;").as_ref(), "\r");
        assert_eq!(unescape("&#1;").as_ref(), ""); // invalid codepoint -> empty
        assert_eq!(unescape("&#xFFFE;").as_ref(), "");
        assert_eq!(unescape("&#xD800;").as_ref(), "\u{fffd}");
        assert_eq!(unescape("&#x110000;").as_ref(), "\u{fffd}");
        // Saturation: arbitrarily long digit runs classify out-of-range.
        let huge = format!("&#{};", "9".repeat(60));
        assert_eq!(unescape(&huge).as_ref(), "\u{fffd}");
        // The greedy-decimal quirk: the digit class stops at 'F'.
        assert_eq!(unescape("&#10FFFF;").as_ref(), "\nFFFF;");
        assert_eq!(unescape("&#0x41;").as_ref(), "\u{fffd}x41;");
    }

    #[test]
    fn degenerate_refs_stay_verbatim() {
        for text in ["&#;", "&#x;", "&;", "&", "&# 65;", "& #65;", "&x;", "&#g;"] {
            assert_eq!(unescape(text).as_ref(), text, "{text:?}");
        }
    }

    #[test]
    fn adjacent_entities_and_the_single_pass_guarantee() {
        assert_eq!(unescape("&&amp;;").as_ref(), "&&;");
        assert_eq!(unescape("&amp&amp").as_ref(), "&&");
        assert_eq!(unescape("&#65&#66;").as_ref(), "AB");
        assert_eq!(unescape("a&amp;b").as_ref(), "a&b");
        // Replacements are never re-scanned.
        assert_eq!(unescape("&#38;amp;Dangerous").as_ref(), "&amp;Dangerous");
    }

    #[test]
    fn multibyte_text_around_entities_survives_the_scan() {
        assert_eq!(unescape(" &amp; ").as_ref(), " & ");
        assert_eq!(
            unescape("\u{e9}&amp;\u{1f600}").as_ref(),
            "\u{e9}&\u{1f600}"
        );
        // A non-ASCII char is a name char per the regex's class; no key can
        // match it, so the group comes back verbatim.
        assert_eq!(unescape("&\u{e9};").as_ref(), "&\u{e9};");
    }

    #[test]
    fn every_numeric_sweep_case_from_the_oracle() {
        // The classification boundaries the Python-side gate sweeps; pinned
        // crate-side for the no-interpreter path (cargo test).
        for (input, expected) in [
            ("&#xD7FF;", "\u{d7ff}"),
            ("&#xE000;", "\u{e000}"),
            ("&#xFFFD;", "\u{fffd}"),
            ("&#127;", ""),
            ("&#0x41;", "\u{fffd}x41;"),
            ("&#x10fffe;", ""),
            ("&#xfffd;", "\u{fffd}"),
        ] {
            assert_eq!(unescape(input).as_ref(), expected, "{input:?}");
        }
        // Every member of both numeric sets, in both spellings: respecting
        // the classification order: an invalid_charrefs remap (the C1 range
        // 0x80-0x9F is in both sets) wins over the invalid-codepoint-to-empty
        // mapping, exactly as _replace_charref checks them.
        for &(cp, value) in INVALID_CHARREFS {
            for input in [format!("&#{cp};"), format!("&#x{cp:x};")] {
                assert_eq!(unescape(&input).as_ref(), value, "{input:?}");
            }
        }
        for &cp in INVALID_CODEPOINTS {
            let expected = match INVALID_CHARREFS.binary_search_by_key(&cp, |&(k, _)| k) {
                Ok(index) => INVALID_CHARREFS[index].1,
                Err(_) => "",
            };
            let input = format!("&#{cp};");
            assert_eq!(unescape(&input).as_ref(), expected, "{input:?}");
        }
    }

    // --- the integer string conversion limit (unescape_checked) ----------
    //
    // The Python-side gate (tests/test_html_unescape.py::
    // TestIntegerParseLimit) pins the boundary against the running
    // interpreter at the default 4300 and at a lowered limit; these crate
    // rows pin the core mechanics without an interpreter, using small limits
    // and the default-shape (fallback) message rendering.

    #[test]
    fn over_limit_decimal_refs_raise_with_cpythons_message_shape() {
        let limit = 100;
        let at_limit = format!("&#{};", "9".repeat(limit));
        let over = format!("&#{};", "9".repeat(limit + 1));
        // At-limit classifies normally (out of range → U+FFFD); over-limit
        // raises carrying the limit and the run itself.
        assert_eq!(
            unescape_checked(&at_limit, Some(limit)).unwrap().as_ref(),
            "\u{fffd}"
        );
        assert_eq!(
            unescape_checked(&over, Some(limit)).unwrap_err(),
            IntMaxStrDigits {
                limit,
                digit_run: "9".repeat(limit + 1),
            }
        );
        // The fallback message shape (the 3.12+/late-3.11 wording, measured
        // on 3.12.7 and 3.13.14); the primary path is the pyo3 layer's
        // `int()` replay.
        assert_eq!(
            unescape_checked(&over, Some(limit)).unwrap_err().message(),
            "Exceeds the limit (100 digits) for integer string conversion: \
             value has 101 digits; use sys.set_int_max_str_digits() to \
             increase the limit"
        );
    }

    #[test]
    fn leading_zeros_count_and_the_raise_precedes_classification() {
        let limit = 100;
        // The count is the run's full length, zeros included: carried by the
        // run itself, so the zeros are in it verbatim.
        let zeros = format!("&#{};", "0".repeat(limit + 1));
        let err = unescape_checked(&zeros, Some(limit)).unwrap_err();
        assert_eq!(err.digits(), limit + 1);
        assert_eq!(err.digit_run, "0".repeat(limit + 1));
        // A value that would Windows-1252-remap (128, zero-padded past the
        // limit) raises too: int() runs before any classification.
        let would_remap = format!("&#{}128;", "0".repeat(limit));
        assert!(unescape_checked(&would_remap, Some(limit)).is_err());
    }

    #[test]
    fn hex_refs_are_exempt_from_the_limit() {
        // Base 16 is a power of two: no limit (measured on 3.12.7/3.13.14),
        // arbitrarily long hex refs still classify, out-of-range → U+FFFD.
        let limit = 100;
        let long_hex = format!("&#x{};", "f".repeat(limit + 500));
        assert_eq!(
            unescape_checked(&long_hex, Some(limit)).unwrap().as_ref(),
            "\u{fffd}"
        );
    }

    #[test]
    fn none_is_the_no_limit_spelling() {
        // Arbitrary-length decimal runs classify under None: the
        // 3.10.0–3.10.6 semantics, and the disabled-limit spelling on
        // 3.10.7+.
        let huge = format!("&#{};", "9".repeat(5000));
        assert_eq!(unescape_checked(&huge, None).unwrap().as_ref(), "\u{fffd}");
        assert_eq!(unescape(&huge).as_ref(), "\u{fffd}");
    }

    // --- strip_html_tags -----------------------------------------------

    #[cfg(feature = "normalize")]
    fn strip(text: &str) -> String {
        strip_html_tags(text).into_owned()
    }

    #[cfg(feature = "normalize")]
    fn strip_with(text: &str, drop: Option<&[&str]>, unescape: bool, collapse: bool) -> String {
        strip_html_tags_with_options(
            text,
            StripHtmlOptions {
                drop_elements: drop,
                unescape,
                collapse_whitespace: collapse,
                ..StripHtmlOptions::default()
            },
        )
        .expect("valid options")
        .into_owned()
    }

    #[cfg(feature = "normalize")]
    fn strip_separated(text: &str, separator: TagSeparator) -> String {
        strip_html_tags_with_options(
            text,
            StripHtmlOptions {
                tag_separator: separator,
                ..StripHtmlOptions::default()
            },
        )
        .expect("valid options")
        .into_owned()
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn plain_text_and_literal_angles_borrow() {
        assert!(matches!(strip_html_tags("plain text"), Cow::Borrowed(_)));
        assert!(matches!(
            strip_html_tags("x < y and 2 > 1"),
            Cow::Borrowed(_)
        ));
        // An unterminated tag at EOF is literal, and the whole input borrows.
        assert!(matches!(strip_html_tags("a <b"), Cow::Borrowed("a <b")));
        assert!(matches!(
            strip_html_tags("a <b title=\"x"),
            Cow::Borrowed(_)
        ));
        // An ampersand that composes no reference leaves the text unchanged.
        assert!(matches!(strip_html_tags("AT&T"), Cow::Borrowed("AT&T")));
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn tags_are_deleted_without_inserting_separators() {
        assert_eq!(strip("<b>Hel</b>lo"), "Hello");
        assert_eq!(strip("<div>a</div><div>b</div>"), "ab");
        assert_eq!(strip("a<br>b"), "ab");
        // A `>` inside a quoted attribute value does not close the tag.
        assert_eq!(strip("<a title=\">\">x</a>"), "x");
        // A quote in a tag name is text, not an opener.
        assert_eq!(strip("<div\"x>y"), "y");
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn comment_forms_and_their_abrupt_close_guards() {
        assert_eq!(strip("a<!-- c -->b"), "ab");
        assert_eq!(strip("<!-->a"), "a");
        assert_eq!(strip("<!--->a"), "a");
        assert_eq!(strip("<!---->a"), "a");
        assert_eq!(strip("a<!-- x --!>b"), "ab");
        // `<!--!>` and `<!---!>` do not abruptly close: the tokenizer reads
        // them as comment text, so they consume to EOF.
        assert_eq!(strip("<!--!>a"), "");
        assert_eq!(strip("<!---!>a"), "");
        assert_eq!(strip("a<!-- x -- >b"), "a");
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn declarations_and_bogus_markup() {
        assert_eq!(strip("<!DOCTYPE html>a"), "a");
        assert_eq!(strip("<?xml version=\"1.0\"?>a"), "a");
        assert_eq!(strip("<!foo"), "");
        assert_eq!(strip("</>a"), "a");
        // `</` not followed by a tag name is literal text.
        assert_eq!(strip("</ x>a"), "</ x>a");
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn script_data_states_find_the_real_end_tag() {
        assert_eq!(strip("<script>var x = 1;</script>after"), "after");
        assert_eq!(strip("<script>x</SCRIPT>y"), "y");
        // `</script>` inside a JS string still closes, as in a browser.
        assert_eq!(strip("<script>var s='</script>';</script>after"), "';after");
        // The double-escaped state: the inner `</script>` only returns to
        // escaped, so the later `</script>` is the one that closes.
        assert_eq!(
            strip("<script><!--<script></script>--></script>after"),
            "after"
        );
        // Escaped data still closes on a real end tag.
        assert_eq!(strip("<script><!-- x </script>after"), "after");
        // `<!-->` and `<!--->` return to plain data immediately, where a
        // following `<script>` is ordinary text. This is the escaped-dash-dash
        // exit; the earlier bug treated them as still escaped and swallowed
        // the rest of the document.
        assert_eq!(strip("<script><!--><script></script>after"), "after");
        assert_eq!(strip("<script><!---><script></script>after"), "after");
        // `<!--!>` is not an exit: it stays escaped, so the inner `<script>`
        // double-escapes and the document runs to EOF.
        assert_eq!(strip("<script><!--!><script></script>after"), "");
        // `/>` is ignored for script, a non-void element.
        assert_eq!(strip("<script/>still text</script>after"), "after");
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn raw_text_bodies_are_non_nesting() {
        assert_eq!(
            strip("<style>a{content:'</style>'}b</style>after"),
            "'}bafter"
        );
        assert_eq!(strip("<title>a<b>c</title>d"), "acd");
        assert_eq!(strip("<textarea>x</textarea>y"), "xy");
        assert_eq!(
            strip_with("<plaintext><b>x</b>", Some(&["plaintext"]), true, false),
            ""
        );
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn drop_containers_nest_and_skip_opaque_inner_bodies() {
        assert_eq!(strip("<template><b>x</b></template>after"), "after");
        assert_eq!(
            strip("<template><template>x</template>y</template>after"),
            "after"
        );
        assert_eq!(
            strip("<template><script>var t='</template>';</script></template>after"),
            "after"
        );
        assert_eq!(
            strip("<template><!-- </template> --></template>after"),
            "after"
        );
        assert_eq!(
            strip_with(
                "a<my-widget><b>x</b></my-widget>b",
                Some(&["my-widget"]),
                true,
                false
            ),
            "ab"
        );
        // An unterminated container fails closed to EOF.
        assert_eq!(strip("<template>x"), "");
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn foreign_elements_honour_self_closing_and_cdata() {
        assert_eq!(strip("<svg><circle/></svg>after"), "after");
        assert_eq!(strip("<svg/>after"), "after");
        assert_eq!(strip("<svg><![CDATA[</svg>]]></svg>after"), "after");
        assert_eq!(strip("<svg><path d=\">\"/></svg>after"), "after");
        assert_eq!(
            strip_with("<math><mi>x</mi></math>after", Some(&["math"]), true, false),
            "after"
        );
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn drop_element_selection_modes() {
        assert_eq!(strip("<script>x</script>y"), "y");
        // An empty set strips tags but keeps every body.
        assert_eq!(
            strip_with("<script>x</script>y", Some(&[]), true, false),
            "xy"
        );
        // A custom set replaces, never extends, the defaults.
        assert_eq!(
            strip_with(
                "<div>x</div><script>y</script>",
                Some(&["div"]),
                true,
                false
            ),
            "y"
        );
        // Tag names are case-insensitive.
        assert_eq!(strip("<SCRIPT>x</SCRIPT>y"), "y");
        // A void element never swallows following text, even when named.
        assert_eq!(strip_with("a<br>b", Some(&["br"]), true, false), "ab");
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn a_separator_joins_surviving_spans_once_per_deletion_run() {
        let space = TagSeparator::Space;
        assert_eq!(
            strip_separated("<p>Hello</p><p>World</p>", space),
            "Hello World"
        );
        assert_eq!(strip_separated("<div>Hello</div>", space), "Hello");
        // Adjacent deletions and dropped subtrees coalesce into one separator.
        assert_eq!(strip_separated("a<br><br>b", space), "a b");
        assert_eq!(
            strip_separated("before<script>x()</script>after", space),
            "before after"
        );
        assert_eq!(
            strip_separated("<p>Hello</p><p></p><p>World</p>", space),
            "Hello World"
        );
        // No leading or trailing separator.
        assert_eq!(strip_separated("<script>x()</script>after", space), "after");
        assert_eq!(strip_separated("<p>Hello</p>", space), "Hello");
        assert_eq!(strip_separated("<b></b>", space), "");
        assert_eq!(strip_separated("<!-- comment -->", space), "");
        // Every deletion class separates: tags, comments, declarations, bogus
        // comments, the bare `</>`, and dropped subtrees.
        assert_eq!(strip_separated("a<b>c</b>d", space), "a c d");
        assert_eq!(strip_separated("a<!--x-->b", space), "a b");
        assert_eq!(strip_separated("a<!DOCTYPE html>b", space), "a b");
        assert_eq!(strip_separated("a<?xml version='1.0'?>b", space), "a b");
        assert_eq!(strip_separated("a</>b", space), "a b");
        assert_eq!(strip_separated("a<template>x</template>b", space), "a b");
        // Literal `<` runs and unterminated tags are text, not boundaries.
        assert_eq!(strip_separated("a < b", space), "a < b");
        assert_eq!(strip_separated("a <b", space), "a <b");
        // The separator is inserted before the entity pass and the collapse.
        assert_eq!(strip_separated("a&amp;<b>b</b>", space), "a& b");
        assert_eq!(
            strip_separated("<p>Hello</p><p>World</p>", TagSeparator::Newline),
            "Hello\nWorld"
        );
        let collapsed = strip_html_tags_with_options(
            "<p>Hello</p><p>World</p>",
            StripHtmlOptions {
                tag_separator: TagSeparator::Newline,
                collapse_whitespace: true,
                ..StripHtmlOptions::default()
            },
        )
        .expect("valid options");
        assert_eq!(collapsed, "Hello World");
        // The default and the explicit no-separator spelling agree.
        assert_eq!(strip_separated("<b>Hel</b>lo", TagSeparator::None), "Hello");
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn a_separator_never_breaks_the_borrow_or_the_deletion_only_bound() {
        // No deletion: the input still borrows, exactly like the default.
        for separator in [
            TagSeparator::None,
            TagSeparator::Space,
            TagSeparator::Newline,
        ] {
            let options = StripHtmlOptions {
                tag_separator: separator,
                ..StripHtmlOptions::default()
            };
            assert!(matches!(
                strip_html_tags_with_options("a <b", options).expect("valid options"),
                Cow::Borrowed("a <b")
            ));
        }
        // The shortest deletable span is two bytes and the longest separator
        // is one, so a deletion-only pass never grows the text.
        for separator in [TagSeparator::Space, TagSeparator::Newline] {
            for text in ["a</>b", "a<></>b", "<p>a</p><p>b</p>", "a<!b"] {
                let options = StripHtmlOptions {
                    unescape: false,
                    tag_separator: separator,
                    ..StripHtmlOptions::default()
                };
                let out = strip_html_tags_with_options(text, options).expect("valid options");
                assert!(out.len() <= text.len(), "{text:?} grew: {out:?}");
            }
        }
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn the_pipeline_order_is_strip_then_unescape_then_collapse() {
        assert_eq!(strip("<b>&amp;</b>"), "&");
        // The tag scan runs before the decode, so encoded markup survives as
        // literal text (this is not a sanitizer).
        assert_eq!(strip("&lt;script&gt;"), "<script>");
        assert_eq!(
            strip_with("&lt;script&gt;", None, false, false),
            "&lt;script&gt;"
        );
        // A dropped body is never decoded, so its refs cannot raise.
        assert_eq!(strip("<script>&amp;</script>"), "");
        assert_eq!(strip_with(" a  b\t", None, true, true), " a b ");
        assert_eq!(strip_with("a&nbsp; b", None, true, true), "a b");
        // Already-collapsed text is a genuine no-op on the collapse stage.
        assert!(matches!(
            strip_html_tags_with_options(
                "a b",
                StripHtmlOptions {
                    collapse_whitespace: true,
                    ..StripHtmlOptions::default()
                }
            )
            .expect("valid options"),
            Cow::Borrowed("a b")
        ));
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn the_over_limit_ref_error_only_reaches_surviving_text() {
        let over = format!("&#{};", "9".repeat(8));
        let drop = DropElementSet::Default;
        assert!(
            strip_html_tags_core(&over, &drop, true, false, TagSeparator::None, Some(4)).is_err()
        );
        assert_eq!(
            strip_html_tags_core(
                &format!("<script>{over}</script>ok"),
                &drop,
                true,
                false,
                TagSeparator::None,
                Some(4)
            )
            .expect("the dropped ref never reaches unescape")
            .as_ref(),
            "ok"
        );
        assert_eq!(
            strip_html_tags_core(
                &format!("<a title=\"{over}\">ok</a>"),
                &drop,
                true,
                false,
                TagSeparator::None,
                Some(4)
            )
            .expect("an attribute ref never reaches unescape")
            .as_ref(),
            "ok"
        );
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn config_errors_are_reported_before_scanning() {
        assert_eq!(
            strip_html_tags_with_options(
                "plain",
                StripHtmlOptions {
                    drop_elements: Some(&["div", "not a name"]),
                    unescape: true,
                    ..StripHtmlOptions::default()
                }
            ),
            Err(StripHtmlConfigError::InvalidDropElement { index: 1 })
        );
        let too_many = vec!["div"; MAX_DROP_ELEMENTS + 1];
        assert_eq!(
            strip_html_tags_with_options(
                "plain",
                StripHtmlOptions {
                    drop_elements: Some(&too_many),
                    unescape: true,
                    ..StripHtmlOptions::default()
                }
            ),
            Err(StripHtmlConfigError::TooManyDropElements {
                limit: MAX_DROP_ELEMENTS
            })
        );
        for valid in ["div", "my-widget", "H1"] {
            assert!(is_valid_drop_element_name(valid), "{valid:?}");
        }
        for invalid in ["", "1div", "di v", ".cls", "div>", "d\u{ef}v"] {
            assert!(!is_valid_drop_element_name(invalid), "{invalid:?}");
        }
    }

    #[cfg(feature = "normalize")]
    #[test]
    fn scan_tag_reports_name_geometry_and_self_closing() {
        let tag = scan_tag(b"<div>", 0).expect("closed");
        assert_eq!((tag.name_start, tag.name_end, tag.end), (1, 4, 5));
        assert!(!tag.self_closing);
        let end = scan_tag(b"</div>", 0).expect("closed");
        assert_eq!((end.name_start, end.name_end, end.end), (2, 5, 6));
        assert!(scan_tag(b"<a/>", 0).expect("closed").self_closing);
        assert!(scan_tag(b"<a />", 0).expect("closed").self_closing);
        // Whitespace after the slash makes it part of an attribute name, not
        // a self-closing marker.
        assert!(!scan_tag(b"<a/ >", 0).expect("closed").self_closing);
        assert!(scan_tag(b"<a", 0).is_none());
        // A quoted value eats a `>` byte.
        assert_eq!(scan_tag(b"<a b='>'>", 0).expect("closed").end, 9);
        // Empty quoted values and quotes at EOF.
        assert_eq!(scan_tag(b"<a b=\"\">", 0).expect("closed").end, 8);
        assert!(scan_tag(b"<a b=\"\"", 0).is_none());
        assert!(scan_tag(b"<a b=\"", 0).is_none());
        assert!(scan_tag(b"<a b='", 0).is_none());
        assert!(scan_tag(b"<svg a=\"\"/>", 0).expect("closed").self_closing);
    }
}
