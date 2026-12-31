//! Pure-`std` character classification and whitespace helpers shared across
//! the crate's per-surface features.
//!
//! These predicates have no dependency of their own, so they live here rather
//! than inside one surface's module: `search_impl`'s word-boundary mode and
//! the redaction scanners share one CPython-exact `\w` spelling,
//! `normalize_impl`/`html_impl`/`pipeline_impl`/`fence_impl`/`json_repair`
//! share one Python whitespace definition and whitespace-collapsing pass, and
//! the URL scanners share one scheme-byte grammar. Keeping them out of
//! `scrub_impl` means enabling a non-redaction surface does not force the
//! redaction family's crypto/ANSI dependencies into its graph.

/// Chars Rust's std classifies as alphanumeric but CPython's `re` `\w`
/// (`L* ∪ N* ∪ _`) does not: the Other_Alphabetic codepoints that are
/// neither letters nor numbers. 19,000 codepoints in 302 sorted,
/// non-adjacent ranges, covering U+0345 through U+3FC3F.
///
/// Provenance: generated 2026-09-12 by intersecting a rustc enumeration of
/// `char::is_alphanumeric()` with the running CPython 3.14's `re.compile(
/// "\\w")` (Unicode 16.0.0, the UCD revision this table pins;
/// the crate doctrine applies: on an older interpreter the only possible
/// divergence is on codepoints that revision leaves unassigned). Regen
/// recipe (both files vendored under tools/): run step 1 against the
/// pinned rustc, then step 2 to fold and diff:
///
/// ```text
/// tmp=$(mktemp -d) && trap 'rm -rf "$tmp"' EXIT &&
///   rustc -O tools/enum.rs -o "$tmp/enum" &&
///   "$tmp/enum" > "$tmp/rust_alnum.txt" &&
///   python3 tools/gen_word_demote_table.py "$tmp/rust_alnum.txt"
/// ```
///
/// Pinned inputs: rustc 1.100, UCD 16.0.0 (see PINNED_RUSTC /
/// PINNED_UNIDATA in the script and the version-pin test in
/// tests/test_scrub_log_text_parity.py: a toolchain or UCD jump that moves
/// the recomputed ranges is a deliberate re-sync of the table, the pins,
/// and the test together, never a silent edit.
///
/// A rustc that adopts a newer UCD can classify newly-assigned
/// Other_Alphabetic codepoints this table does not list; the crate-side
/// spot-check pins below are the
/// tripwires.
#[cfg(any(feature = "search", feature = "redaction"))]
const WORD_DEMOTE_RANGES: &[(u32, u32)] = &[
    (0x0345, 0x0345),
    (0x0363, 0x036F),
    (0x0558, 0x0558),
    (0x058B, 0x058C),
    (0x05B0, 0x05BD),
    (0x05BF, 0x05BF),
    (0x05C1, 0x05C2),
    (0x05C4, 0x05C5),
    (0x05C7, 0x05C9),
    (0x0610, 0x061A),
    (0x064B, 0x0657),
    (0x0659, 0x065F),
    (0x0670, 0x0670),
    (0x06D6, 0x06DC),
    (0x06E1, 0x06E4),
    (0x06E7, 0x06E8),
    (0x06ED, 0x06ED),
    (0x0711, 0x0711),
    (0x0730, 0x073F),
    (0x07A6, 0x07B0),
    (0x0816, 0x0817),
    (0x081B, 0x0823),
    (0x0825, 0x0827),
    (0x0829, 0x082C),
    (0x088F, 0x088F),
    (0x0897, 0x0897),
    (0x08D4, 0x08DF),
    (0x08E3, 0x08E9),
    (0x08F0, 0x0903),
    (0x093A, 0x093B),
    (0x093E, 0x094C),
    (0x094E, 0x094F),
    (0x0955, 0x0957),
    (0x0962, 0x0963),
    (0x0981, 0x0983),
    (0x09BE, 0x09C4),
    (0x09C7, 0x09C8),
    (0x09CB, 0x09CC),
    (0x09D7, 0x09D7),
    (0x09E2, 0x09E3),
    (0x0A01, 0x0A03),
    (0x0A3E, 0x0A42),
    (0x0A47, 0x0A48),
    (0x0A4B, 0x0A4C),
    (0x0A51, 0x0A51),
    (0x0A70, 0x0A71),
    (0x0A75, 0x0A75),
    (0x0A81, 0x0A83),
    (0x0ABE, 0x0AC5),
    (0x0AC7, 0x0AC9),
    (0x0ACB, 0x0ACC),
    (0x0AE2, 0x0AE3),
    (0x0AFA, 0x0AFC),
    (0x0B01, 0x0B03),
    (0x0B3E, 0x0B44),
    (0x0B47, 0x0B48),
    (0x0B4B, 0x0B4C),
    (0x0B56, 0x0B57),
    (0x0B62, 0x0B63),
    (0x0B82, 0x0B82),
    (0x0BBE, 0x0BC2),
    (0x0BC6, 0x0BC8),
    (0x0BCA, 0x0BCC),
    (0x0BD7, 0x0BD7),
    (0x0C00, 0x0C04),
    (0x0C3E, 0x0C44),
    (0x0C46, 0x0C48),
    (0x0C4A, 0x0C4C),
    (0x0C55, 0x0C56),
    (0x0C5C, 0x0C5C),
    (0x0C62, 0x0C63),
    (0x0C81, 0x0C83),
    (0x0CBE, 0x0CC4),
    (0x0CC6, 0x0CC8),
    (0x0CCA, 0x0CCC),
    (0x0CD5, 0x0CD6),
    (0x0CDC, 0x0CDC),
    (0x0CE2, 0x0CE3),
    (0x0CF3, 0x0CF3),
    (0x0D00, 0x0D03),
    (0x0D3E, 0x0D44),
    (0x0D46, 0x0D48),
    (0x0D4A, 0x0D4C),
    (0x0D57, 0x0D57),
    (0x0D62, 0x0D63),
    (0x0D81, 0x0D83),
    (0x0DCF, 0x0DD4),
    (0x0DD6, 0x0DD6),
    (0x0DD8, 0x0DDF),
    (0x0DF2, 0x0DF3),
    (0x0E31, 0x0E31),
    (0x0E34, 0x0E3A),
    (0x0E4D, 0x0E4D),
    (0x0EB1, 0x0EB1),
    (0x0EB4, 0x0EB9),
    (0x0EBB, 0x0EBC),
    (0x0ECD, 0x0ECD),
    (0x0F71, 0x0F83),
    (0x0F8D, 0x0F97),
    (0x0F99, 0x0FBC),
    (0x102B, 0x1036),
    (0x1038, 0x1038),
    (0x103B, 0x103E),
    (0x1056, 0x1059),
    (0x105E, 0x1060),
    (0x1062, 0x1064),
    (0x1067, 0x106D),
    (0x1071, 0x1074),
    (0x1082, 0x108D),
    (0x108F, 0x108F),
    (0x109A, 0x109D),
    (0x1712, 0x1713),
    (0x1732, 0x1733),
    (0x1752, 0x1753),
    (0x1772, 0x1773),
    (0x17B6, 0x17C8),
    (0x1885, 0x1886),
    (0x18A9, 0x18A9),
    (0x1920, 0x192B),
    (0x1930, 0x1938),
    (0x1A17, 0x1A1B),
    (0x1A55, 0x1A5E),
    (0x1A61, 0x1A74),
    (0x1ABF, 0x1AC0),
    (0x1ACC, 0x1ACE),
    (0x1B00, 0x1B04),
    (0x1B35, 0x1B43),
    (0x1B80, 0x1B82),
    (0x1BA1, 0x1BA9),
    (0x1BAC, 0x1BAD),
    (0x1BE7, 0x1BF1),
    (0x1C24, 0x1C36),
    (0x1DD3, 0x1DF4),
    (0x208F, 0x208F),
    (0x209D, 0x209F),
    (0x24B6, 0x24E9),
    (0x2DE0, 0x2DFF),
    (0xA674, 0xA67B),
    (0xA69E, 0xA69F),
    (0xA7CE, 0xA7CF),
    (0xA7D2, 0xA7D2),
    (0xA7D4, 0xA7D4),
    (0xA7DD, 0xA7DD),
    (0xA7E2, 0xA7E2),
    (0xA7F1, 0xA7F1),
    (0xA802, 0xA802),
    (0xA80B, 0xA80B),
    (0xA823, 0xA827),
    (0xA880, 0xA881),
    (0xA8B4, 0xA8C3),
    (0xA8C5, 0xA8C5),
    (0xA8FF, 0xA8FF),
    (0xA926, 0xA92A),
    (0xA947, 0xA952),
    (0xA980, 0xA983),
    (0xA9B4, 0xA9BF),
    (0xA9E5, 0xA9E5),
    (0xAA29, 0xAA36),
    (0xAA43, 0xAA43),
    (0xAA4C, 0xAA4D),
    (0xAA7B, 0xAA7D),
    (0xAAB0, 0xAAB0),
    (0xAAB2, 0xAAB4),
    (0xAAB7, 0xAAB8),
    (0xAABE, 0xAABE),
    (0xAAEB, 0xAAEF),
    (0xAAF5, 0xAAF5),
    (0xAB6C, 0xAB6D),
    (0xABE3, 0xABEA),
    (0xFB1E, 0xFB1E),
    (0x10376, 0x1037A),
    (0x107BB, 0x107BF),
    (0x10940, 0x10959),
    (0x10A01, 0x10A03),
    (0x10A05, 0x10A06),
    (0x10A0C, 0x10A0F),
    (0x10D24, 0x10D27),
    (0x10D69, 0x10D69),
    (0x10EAB, 0x10EAC),
    (0x10EC5, 0x10EC7),
    (0x10ECB, 0x10ECD),
    (0x10ED9, 0x10EEE),
    (0x10EF3, 0x10EF3),
    (0x10EF5, 0x10EF5),
    (0x10EF7, 0x10EF8),
    (0x10EFA, 0x10EFC),
    (0x11000, 0x11002),
    (0x11038, 0x11045),
    (0x11073, 0x11074),
    (0x11080, 0x11082),
    (0x110B0, 0x110B8),
    (0x110C2, 0x110C2),
    (0x11100, 0x11102),
    (0x11127, 0x11132),
    (0x11145, 0x11146),
    (0x11180, 0x11182),
    (0x111B3, 0x111BF),
    (0x111CE, 0x111CF),
    (0x1122C, 0x11234),
    (0x11237, 0x11237),
    (0x1123E, 0x1123E),
    (0x11241, 0x11241),
    (0x112DF, 0x112E8),
    (0x11300, 0x11303),
    (0x1133E, 0x11344),
    (0x11347, 0x11348),
    (0x1134B, 0x1134C),
    (0x11357, 0x11357),
    (0x11362, 0x11363),
    (0x113B8, 0x113C0),
    (0x113C2, 0x113C2),
    (0x113C5, 0x113C5),
    (0x113C7, 0x113CA),
    (0x113CC, 0x113CD),
    (0x11435, 0x11441),
    (0x11443, 0x11445),
    (0x114B0, 0x114C1),
    (0x115AF, 0x115B5),
    (0x115B8, 0x115BE),
    (0x115DC, 0x115DD),
    (0x11630, 0x1163E),
    (0x11640, 0x11640),
    (0x116AB, 0x116B5),
    (0x1171D, 0x1172A),
    (0x1182C, 0x11838),
    (0x11930, 0x11935),
    (0x11937, 0x11938),
    (0x1193B, 0x1193C),
    (0x11940, 0x11940),
    (0x11942, 0x11942),
    (0x119D1, 0x119D7),
    (0x119DA, 0x119DF),
    (0x119E4, 0x119E4),
    (0x11A01, 0x11A0A),
    (0x11A35, 0x11A39),
    (0x11A3B, 0x11A3E),
    (0x11A51, 0x11A5B),
    (0x11A8A, 0x11A97),
    (0x11B0A, 0x11B0A),
    (0x11B60, 0x11B67),
    (0x11C2F, 0x11C36),
    (0x11C38, 0x11C3E),
    (0x11C92, 0x11CA7),
    (0x11CA9, 0x11CB6),
    (0x11D31, 0x11D36),
    (0x11D3A, 0x11D3A),
    (0x11D3C, 0x11D3D),
    (0x11D3F, 0x11D41),
    (0x11D43, 0x11D43),
    (0x11D47, 0x11D47),
    (0x11D8A, 0x11D8E),
    (0x11D90, 0x11D91),
    (0x11D93, 0x11D96),
    (0x11DB0, 0x11DDB),
    (0x11DE0, 0x11DE9),
    (0x11DF0, 0x11DF1),
    (0x11EF3, 0x11EF6),
    (0x11F00, 0x11F01),
    (0x11F03, 0x11F03),
    (0x11F34, 0x11F3A),
    (0x11F3E, 0x11F40),
    (0x1246F, 0x1246F),
    (0x12475, 0x1247F),
    (0x12550, 0x12686),
    (0x1611E, 0x1612E),
    (0x16EA0, 0x16EB8),
    (0x16EBB, 0x16ED3),
    (0x16F4F, 0x16F4F),
    (0x16F51, 0x16F87),
    (0x16F8F, 0x16F92),
    (0x16FF0, 0x16FF6),
    (0x187F8, 0x187FF),
    (0x18CD6, 0x18CDA),
    (0x18D09, 0x18D20),
    (0x18D80, 0x18DF2),
    (0x18E00, 0x19191),
    (0x191A0, 0x191D2),
    (0x1B123, 0x1B128),
    (0x1B168, 0x1B168),
    (0x1BC9E, 0x1BC9E),
    (0x1D6A6, 0x1D6A6),
    (0x1DF1F, 0x1DF24),
    (0x1DF2B, 0x1DF81),
    (0x1DF90, 0x1DF96),
    (0x1DFCD, 0x1E006),
    (0x1E008, 0x1E018),
    (0x1E01B, 0x1E021),
    (0x1E023, 0x1E024),
    (0x1E026, 0x1E02A),
    (0x1E08F, 0x1E08F),
    (0x1E6C0, 0x1E6DE),
    (0x1E6E0, 0x1E6F5),
    (0x1E6FE, 0x1E6FF),
    (0x1E947, 0x1E947),
    (0x1F130, 0x1F149),
    (0x1F150, 0x1F169),
    (0x1F170, 0x1F189),
    (0x2B73A, 0x2B73F),
    (0x2B81E, 0x2B81E),
    (0x2CEA2, 0x2CEAD),
    (0x323B0, 0x33479),
    (0x3D000, 0x3FC3F),
];

/// CPython `re`'s `\w` for one char: `_`, or alphanumeric under Rust's std
/// MINUS the Other_Alphabetic codepoints Python's letter/number classes
/// reject (see [`WORD_DEMOTE_RANGES`]).
///
/// The crate's single spelling of `\w`: `search_impl`'s word-boundary mode
/// calls it for the same reason the redaction scanners do: one authority, so
/// a pattern searched at a `\w` boundary and a secret masked at a `\w`
/// boundary can never disagree about which scalars are word characters.
#[cfg(any(feature = "search", feature = "redaction"))]
pub(crate) fn is_python_word(c: char) -> bool {
    if c.is_ascii() {
        // 1-byte fast path: over ASCII, CPython's `\w` is exactly
        // alphanumeric-or-underscore, so the Unicode classification and the
        // demotion-table search are both skipped.
        return c.is_ascii_alphanumeric() || c == '_';
    }
    c.is_alphanumeric() && !word_demoted(c as u32)
}

#[cfg(any(feature = "search", feature = "redaction"))]
fn word_demoted(cp: u32) -> bool {
    WORD_DEMOTE_RANGES
        .binary_search_by(|&(lo, hi)| {
            if cp < lo {
                std::cmp::Ordering::Greater
            } else if cp > hi {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        })
        .is_ok()
}

/// Whether `c` is whitespace in Python's `str.isspace()` sense, which is also
/// CPython `re`'s `\s`: the Unicode `White_Space` property Rust's
/// `char::is_whitespace` implements, plus the four file-separator controls
/// `U+001C..=U+001F` Python accepts and the property does not.
///
/// Shared by the folding core's `collapse_whitespace` option,
/// `normalize_impl`'s pipeline, `html_impl`'s tag stripper,
/// `pipeline_impl`'s transforms, `fence_impl`'s whitespace-only lines, and
/// `json_repair`'s whitespace walks.
#[cfg(any(
    feature = "fold",
    feature = "redaction",
    feature = "normalize",
    feature = "chunk",
    feature = "json",
    feature = "retrieval"
))]
pub(crate) fn is_py_whitespace(c: char) -> bool {
    matches!(c, '\u{1c}'..='\u{1f}') || c.is_whitespace()
}

/// The name the redaction scanners use for the same predicate.
#[cfg(feature = "redaction")]
pub(crate) use is_py_whitespace as is_python_space;

/// A byte of the scheme grammar `[a-zA-Z0-9+.-]`, shared by the `url` rule's
/// scanner in `scrub_impl` and the URL scanner in `url_scan_impl` (ASCII, so
/// a byte check is a char check here). `gfm_strip_impl`'s autolink parser
/// spells the same class inline because that module compiles under the
/// `documents` feature without `redaction`.
#[cfg(feature = "redaction")]
pub(crate) fn is_scheme_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')
}

#[cfg(any(
    feature = "chunk",
    feature = "chunk-quality",
    feature = "fuzzy",
    feature = "json"
))]
#[inline]
pub(crate) fn count_utf8_chars(text: &str) -> usize {
    text.as_bytes()
        .iter()
        .filter(|&b| (b & 0xC0) != 0x80)
        .count()
}

/// A text's codepoint count, ASCII-first: pure-ASCII text answers its own
/// byte length (every ASCII byte is the one-byte UTF-8 encoding of exactly
/// one codepoint), and non-ASCII text pays the branchless byte pass: every
/// UTF-8 codepoint begins at a byte that is not a continuation byte
/// (`0b10xxxxxx`), so counting non-continuation bytes is counting
/// codepoints. The allocation-free spelling of `text.chars().count()`'s
/// answer used by the chunkers and their grapheme indices.
#[cfg(any(
    feature = "chunk",
    feature = "chunk-quality",
    feature = "fuzzy",
    feature = "json"
))]
pub(crate) fn char_count(text: &str) -> usize {
    if text.is_ascii() {
        text.len()
    } else {
        count_utf8_chars(text)
    }
}

/// Collapse every maximal run of [`is_py_whitespace`] codepoints in `text` to
/// exactly one ASCII space, borrowing when nothing changes.
///
/// Leading and trailing whitespace becomes a single leading or trailing space
/// too: this primitive never trims (a caller wanting that composes `.strip()`,
/// and `tors.normalize` remains the trimming pipeline). `apply_pipeline`'s
/// `collapse_whitespace` flag and `strip_html_tags`'s `collapse_whitespace=`
/// both read this one implementation.
///
/// Borrowed inputs are exactly those whose every whitespace run is already a
/// single `' '`: a run longer than one, or a single non-space whitespace
/// character, is a change.
#[cfg(any(feature = "normalize", feature = "retrieval"))]
pub(crate) fn collapse_whitespace_runs_cow(text: &str) -> std::borrow::Cow<'_, str> {
    let mut chars = text.char_indices().peekable();
    let mut split = None;
    while let Some((index, c)) = chars.next() {
        if !is_py_whitespace(c) {
            continue;
        }
        let already_collapsed =
            c == ' ' && !matches!(chars.peek(), Some(&(_, next)) if is_py_whitespace(next));
        if !already_collapsed {
            split = Some(index);
            break;
        }
    }
    let Some(split) = split else {
        return std::borrow::Cow::Borrowed(text);
    };
    let mut out = String::with_capacity(text.len());
    out.push_str(&text[..split]);
    let mut in_run = false;
    for c in text[split..].chars() {
        if is_py_whitespace(c) {
            if !in_run {
                out.push(' ');
                in_run = true;
            }
        } else {
            out.push(c);
            in_run = false;
        }
    }
    std::borrow::Cow::Owned(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(any(feature = "search", feature = "redaction"))]
    #[test]
    fn word_demote_table_is_sorted_disjoint_and_populated() {
        assert!(WORD_DEMOTE_RANGES.len() == 302);
        for pair in WORD_DEMOTE_RANGES.windows(2) {
            assert!(pair[0].1 < pair[1].0, "overlapping or unsorted ranges");
        }
    }

    #[cfg(any(feature = "search", feature = "redaction"))]
    #[test]
    fn word_classification_spot_checks() {
        // Demoted (Other_Alphabetic, non-letter/non-number): the seam the
        // table exists for.
        for c in ['\u{0345}', '\u{093e}', '\u{24b6}', '\u{1f170}'] {
            assert!(
                word_demoted(c as u32),
                "U+{:04X} should be demoted",
                c as u32
            );
            assert!(!is_python_word(c));
        }
        // Word under both: letters, digits, `_`, CJK numerals (Numeric_Type
        // letters), Nl, No.
        for c in ['a', 'Z', '5', '_', 'é', '五', '\u{2167}', '\u{00b2}'] {
            assert!(
                is_python_word(c),
                "U+{:04X} should be a word char",
                c as u32
            );
        }
        // Non-word under both: punctuation, whitespace, controls.
        for c in ['-', '.', '+', ' ', '\t', '@', '\u{1c}'] {
            assert!(!is_python_word(c));
        }
    }

    #[cfg(any(
        feature = "fold",
        feature = "redaction",
        feature = "normalize",
        feature = "chunk",
        feature = "json",
        feature = "retrieval"
    ))]
    #[test]
    fn space_classification_spot_checks() {
        // The file separators: Python \s yes, Rust is_whitespace no.
        for c in ['\u{1c}', '\u{1d}', '\u{1e}', '\u{1f}'] {
            assert!(is_py_whitespace(c) && !c.is_whitespace());
        }
        // Shared: the ASCII set, NBSP, U+2028/2029.
        for c in [' ', '\t', '\n', '\r', '\u{a0}', '\u{2028}', '\u{2029}'] {
            assert!(is_py_whitespace(c));
        }
        // Neither: ZWSP, word chars.
        for c in ['\u{200b}', 'a', '@'] {
            assert!(!is_py_whitespace(c));
        }
    }

    #[cfg(any(
        feature = "fold",
        feature = "redaction",
        feature = "normalize",
        feature = "chunk",
        feature = "json",
        feature = "retrieval"
    ))]
    #[test]
    fn space_table_exhaustive_definition_holds() {
        // Definition self-check over 0..0x110000, not UCD coverage: it is
        // tautological against the definition by construction; its job is
        // only to fail if a future edit touches the definition without
        // updating the seam docs. UCD coverage lives in the split-out pins:
        // the Python-side exhaustive re-vs-isspace pin and the
        // file-separator spot checks (both directions of the seam).
        for cp in 0..=0x10FFFFu32 {
            let Some(c) = char::from_u32(cp) else {
                continue;
            };
            assert_eq!(
                is_py_whitespace(c),
                c.is_whitespace() || matches!(c, '\u{1c}'..='\u{1f}'),
                "U+{cp:04X}"
            );
        }
    }
}
