//! Conversion from `tors-core`'s two internal coordinate spaces into the UTF-16
//! code-unit offsets a JavaScript `String.prototype.slice` uses.
//!
//! `tors-core` reports positions in the space its scanners already walk:
//!
//! - `secret_impl` (`SecretSpan`) and `pii_impl` (`ReportSpan`) emit **UTF-8
//!   byte** offsets into the input;
//! - `fold_impl` (`Folded::origins`) and `redactor_impl` (`SpanInfo`) emit
//!   **Unicode scalar (codepoint)** offsets.
//!
//! Neither is what JavaScript indexes strings with: a JS string is a sequence of
//! UTF-16 code units, so an astral scalar (`🔐`) occupies two of them and every
//! offset after it shifts by one per astral scalar before it. Every conversion
//! here is one O(n) pass over the text (plus the sort of the requested offsets),
//! with an O(1) `text.is_ascii()` fast path where all three spaces coincide.

/// The length of `text` in UTF-16 code units: what `text.length` reports in
/// JavaScript.
#[must_use]
pub fn utf16_len(text: &str) -> usize {
    if text.is_ascii() {
        return text.len();
    }
    text.chars().map(char::len_utf16).sum()
}

/// Measure `text` in UTF-16 code units and collect the UTF-16 offset of the
/// trailing surrogate for every astral scalar, in ascending order.
///
/// ASCII and BMP-only text leave the vector empty without allocating.
#[must_use]
pub fn utf16_len_and_astral_mids(text: &str) -> (usize, Vec<usize>) {
    if text.is_ascii() {
        return (text.len(), Vec::new());
    }
    let mut utf16 = 0usize;
    let mut mids = Vec::new();
    for ch in text.chars() {
        let width = ch.len_utf16();
        if width == 2 {
            mids.push(utf16 + 1);
        }
        utf16 += width;
    }
    (utf16, mids)
}

/// Widen an in-bounds UTF-16 span so neither endpoint splits an astral scalar
/// whose trailing surrogate sits in `astral_mids`.
#[must_use]
pub fn snap_utf16_span(astral_mids: &[usize], start: usize, end: usize) -> (usize, usize) {
    if astral_mids.is_empty() {
        return (start, end);
    }
    let start = if astral_mids.binary_search(&start).is_ok() {
        start - 1
    } else {
        start
    };
    let end = if astral_mids.binary_search(&end).is_ok() {
        end + 1
    } else {
        end
    };
    (start, end)
}

/// Convert UTF-8 byte offsets in `text` into UTF-16 code-unit offsets, in place.
///
/// `offsets` need not be sorted and may repeat; each value is converted on its
/// own. A byte offset that lands inside a scalar maps to the offset of the
/// scalar that follows it — the defensive direction for a boundary the scanners
/// never emit.
pub fn bytes_to_utf16(text: &str, offsets: &mut [usize]) {
    convert(text, offsets, Coordinate::Bytes);
}

/// Convert Unicode scalar (codepoint) offsets in `text` into UTF-16 code-unit
/// offsets, in place.
///
/// `offsets` need not be sorted and may repeat. An offset past the last scalar
/// maps to the text's total UTF-16 length.
pub fn codepoints_to_utf16(text: &str, offsets: &mut [usize]) {
    convert(text, offsets, Coordinate::Codepoints);
}

/// Rewrite byte-offset spans in `text` to UTF-16 code-unit offsets in place.
///
/// Short-circuits on empty slices and clamps without allocating for ASCII text.
pub fn remap_byte_spans<T>(
    text: &str,
    spans: &mut [T],
    bounds: impl FnMut(&mut T) -> (&mut usize, &mut usize),
) {
    remap_spans(text, spans, Coordinate::Bytes, bounds);
}

/// Rewrite codepoint-offset spans in `text` to UTF-16 code-unit offsets in place.
///
/// Short-circuits on empty slices and clamps without allocating for ASCII text.
pub fn remap_codepoint_spans<T>(
    text: &str,
    spans: &mut [T],
    bounds: impl FnMut(&mut T) -> (&mut usize, &mut usize),
) {
    remap_spans(text, spans, Coordinate::Codepoints, bounds);
}

/// A folded text's origin map, expanded into UTF-16 code units.
#[derive(Debug, PartialEq, Eq)]
pub struct FoldedOrigins {
    /// Per folded UTF-16 code unit, the first UTF-16 code unit of the source
    /// range that produced it. Non-decreasing.
    pub starts: Vec<usize>,
    /// Per folded UTF-16 code unit, one past the last UTF-16 code unit of that
    /// source range; `None` when `starts[k] + 1` is already exact for every
    /// entry (no astral source scalar or collapsed whitespace run).
    pub ends: Option<Vec<usize>>,
}

/// The UTF-16 offset of every scalar boundary in `text`: entry `i` is where
/// scalar `i` starts, and the last entry is the text's UTF-16 length.
fn scalar_utf16_offsets(text: &str) -> Vec<usize> {
    let mut offsets = Vec::with_capacity(text.chars().count() + 1);
    let mut utf16 = 0usize;
    offsets.push(0);
    for ch in text.chars() {
        utf16 += ch.len_utf16();
        offsets.push(utf16);
    }
    offsets
}

/// Expand per-scalar fold origins into per-UTF-16-code-unit origins.
///
/// `origins[k]` is the source scalar index that folded scalar `k` came from
/// (`fold_impl::Folded::origins`); the result has one entry per UTF-16 code
/// unit of `folded`. A fold can re-shape a scalar — NFKC maps astral
/// `U+1D400` to the BMP `A`, expands `ﬁ` to `fi`, and the table modes delete a
/// scalar outright — so every folded code unit maps onto its source scalar's
/// *range*, not onto a synthesized per-unit position: a span that starts or
/// ends inside a folded scalar must unfold to the whole source scalar rather
/// than to a lone surrogate or a fragment of it.
///
/// `origin_ends` is the collapse companion of `origins` (`fold_impl`'s
/// `origin_ends`): when present, entry `k` names the source scalar just past
/// the range folded scalar `k` covers, so a whitespace run collapsed across
/// several source scalars unfolds onto the whole run.
///
/// # Panics
///
/// Debug builds assert the `fold_impl` invariants `origins.len()` ==
/// `folded.chars().count()`, that `origins` is non-decreasing, and that
/// `origin_ends` (when present) has the same length. The production caller
/// obtains `source`, `folded`, and the maps from the same core result;
/// caller-supplied wire documents are validated separately by
/// [`crate::core::unfold_spans_json`].
#[must_use]
pub fn fold_origins_to_utf16(
    source: &str,
    folded: &str,
    origins: &[usize],
    origin_ends: Option<&[usize]>,
) -> FoldedOrigins {
    debug_assert_eq!(
        origins.len(),
        folded.chars().count(),
        "one origin per folded scalar"
    );
    if let Some(ends) = origin_ends {
        return fold_origins_and_ends_to_utf16(source, folded, origins, ends);
    }
    if source.is_ascii() && folded.is_ascii() {
        let len = source.len();
        return FoldedOrigins {
            starts: origins
                .iter()
                .take(folded.len())
                .map(|&origin| origin.min(len))
                .collect(),
            ends: None,
        };
    }
    debug_assert!(
        origins.is_sorted(),
        "fold_impl emits one non-decreasing origin per folded scalar"
    );
    let mut starts = Vec::with_capacity(utf16_len(folded));
    // Built only once an astral source scalar is actually kept: a BMP-only
    // map's ends are `start + 1`, so carrying a second vector would be pure
    // waste on the common fold.
    let mut ends: Option<Vec<usize>> = None;
    let mut source_chars = source.chars().peekable();
    let mut scalar_index = 0usize;
    let mut src_utf16 = 0usize;
    for (&target, folded_char) in origins.iter().zip(folded.chars()) {
        while scalar_index < target {
            let Some(ch) = source_chars.next() else {
                break;
            };
            src_utf16 += ch.len_utf16();
            scalar_index += 1;
        }
        // The scalar at `target` itself stays in the iterator: the next, larger
        // origin steps over it, and a repeated origin (a scalar expanded to
        // several folded scalars) needs its width again.
        let width = source_chars.peek().map_or(1, |ch| ch.len_utf16());
        if width == 2 && ends.is_none() {
            // Every source scalar visited so far was one code unit wide, so the
            // entries already emitted end at their start plus one.
            ends = Some(starts.iter().map(|&start| start + 1).collect());
        }
        for _ in 0..folded_char.len_utf16() {
            starts.push(src_utf16);
            if let Some(ends) = ends.as_mut() {
                ends.push(src_utf16 + width);
            }
        }
    }
    FoldedOrigins { starts, ends }
}

/// The collapsed-run lane of [`fold_origins_to_utf16`]: both maps present, so
/// each folded code unit's source *range* comes from the two scalar indexes
/// translated into UTF-16 space. Pure-ASCII sources translate without building
/// a prefix table because scalar and UTF-16 indices coincide; non-ASCII
/// sources build one prefix vector over the source scalars to answer every
/// lookup in O(1).
#[must_use]
fn fold_origins_and_ends_to_utf16(
    source: &str,
    folded: &str,
    origins: &[usize],
    origin_ends: &[usize],
) -> FoldedOrigins {
    debug_assert_eq!(
        origin_ends.len(),
        origins.len(),
        "one collapsed-run end per folded scalar"
    );
    if source.is_ascii() {
        let len = source.len();
        if folded.is_ascii() {
            return FoldedOrigins {
                starts: origins
                    .iter()
                    .take(folded.len())
                    .map(|&origin| origin.min(len))
                    .collect(),
                ends: Some(
                    origin_ends
                        .iter()
                        .take(folded.len())
                        .map(|&end| end.min(len))
                        .collect(),
                ),
            };
        }
        let folded_units = utf16_len(folded);
        let mut starts = Vec::with_capacity(folded_units);
        let mut ends = Vec::with_capacity(folded_units);
        for ((&start, &end), folded_char) in origins.iter().zip(origin_ends).zip(folded.chars()) {
            let (start, end) = (start.min(len), end.min(len));
            for _ in 0..folded_char.len_utf16() {
                starts.push(start);
                ends.push(end);
            }
        }
        return FoldedOrigins {
            starts,
            ends: Some(ends),
        };
    }
    let prefix = scalar_utf16_offsets(source);
    let total = prefix[prefix.len() - 1];
    let unit = |scalar: usize| prefix.get(scalar).copied().unwrap_or(total);
    let folded_units = utf16_len(folded);
    let mut starts = Vec::with_capacity(folded_units);
    let mut ends = Vec::with_capacity(folded_units);
    for ((&start, &end), folded_char) in origins.iter().zip(origin_ends).zip(folded.chars()) {
        let (start, end) = (unit(start), unit(end));
        for _ in 0..folded_char.len_utf16() {
            starts.push(start);
            ends.push(end);
        }
    }
    FoldedOrigins {
        starts,
        ends: Some(ends),
    }
}

/// Which coordinate space the requested offsets are expressed in.
#[derive(Clone, Copy)]
enum Coordinate {
    Bytes,
    Codepoints,
}

fn remap_spans<T>(
    text: &str,
    spans: &mut [T],
    coordinate: Coordinate,
    mut bounds: impl FnMut(&mut T) -> (&mut usize, &mut usize),
) {
    if spans.is_empty() {
        return;
    }
    if text.is_ascii() {
        let len = text.len();
        for span in spans {
            let (start, end) = bounds(span);
            *start = (*start).min(len);
            *end = (*end).min(len);
        }
        return;
    }
    let mut offsets = Vec::with_capacity(spans.len() * 2);
    for span in spans.iter_mut() {
        let (start, end) = bounds(span);
        offsets.push(*start);
        offsets.push(*end);
    }
    convert_non_ascii(text, &mut offsets, coordinate);
    for (span, pair) in spans.iter_mut().zip(offsets.as_chunks::<2>().0) {
        let (start, end) = bounds(span);
        *start = pair[0];
        *end = pair[1];
    }
}

/// The one conversion walk both spaces share: advance a cursor through `text`'s
/// scalars until it reaches each requested offset, accumulating UTF-16 code
/// units, then record the accumulated position.
fn convert(text: &str, offsets: &mut [usize], coordinate: Coordinate) {
    if offsets.is_empty() {
        return;
    }
    // Pure ASCII: byte, scalar, and UTF-16 indices all coincide. Past-end
    // offsets still clamp to the total length, as they do in the general walk.
    if text.is_ascii() {
        let len = text.len();
        for offset in offsets {
            *offset = (*offset).min(len);
        }
        return;
    }
    convert_non_ascii(text, offsets, coordinate);
}

fn convert_non_ascii(text: &str, offsets: &mut [usize], coordinate: Coordinate) {
    let mut scalars = text.char_indices().peekable();
    // The UTF-16 index of the next unvisited scalar, and its scalar index.
    let mut utf16 = 0usize;
    let mut scalar_index = 0usize;
    let mut advance = |target: usize| -> usize {
        while let Some(&(byte_index, scalar)) = scalars.peek() {
            let here = match coordinate {
                Coordinate::Bytes => byte_index,
                Coordinate::Codepoints => scalar_index,
            };
            if here >= target {
                break;
            }
            utf16 += scalar.len_utf16();
            scalar_index += 1;
            scalars.next();
        }
        utf16
    };
    if offsets.is_sorted() {
        for offset in offsets {
            *offset = advance(*offset);
        }
        return;
    }
    let mut order: Vec<usize> = (0..offsets.len()).collect();
    order.sort_unstable_by_key(|&index| offsets[index]);
    for index in order {
        offsets[index] = advance(offsets[index]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utf16_len_counts_code_units_not_bytes_or_scalars() {
        assert_eq!(utf16_len(""), 0);
        assert_eq!(utf16_len("plain ascii"), 11);
        // Five scalars, five code units, six UTF-8 bytes.
        assert_eq!(utf16_len("héllo"), 5);
        // Three scalars, three code units, nine UTF-8 bytes.
        assert_eq!(utf16_len("日本語"), 3);
        // One scalar, two code units, four UTF-8 bytes.
        assert_eq!(utf16_len("🔐"), 2);
        assert_eq!(utf16_len("a🔐b"), 4);
    }

    #[test]
    fn ascii_offsets_pass_through_unchanged() {
        let text = "plain ascii";
        let mut bytes = vec![0, 3, 5, 11];
        let mut scalars = vec![0, 3, 5, 11];
        bytes_to_utf16(text, &mut bytes);
        codepoints_to_utf16(text, &mut scalars);
        assert_eq!(bytes, vec![0, 3, 5, 11]);
        assert_eq!(scalars, vec![0, 3, 5, 11]);
    }

    #[test]
    fn past_end_offsets_clamp_on_the_ascii_fast_path() {
        let mut bytes = vec![4, 0, 3];
        bytes_to_utf16("abc", &mut bytes);
        assert_eq!(bytes, vec![3, 0, 3]);

        let mut scalars = vec![4, 0, 3];
        codepoints_to_utf16("abc", &mut scalars);
        assert_eq!(scalars, vec![3, 0, 3]);
    }

    #[test]
    fn byte_offsets_span_ascii_bmp_and_astral() {
        // h(0) é(1..3) l(3) l(4) o(5) 🔐(6..10) x(10)
        let text = "héllo🔐x";
        let mut offsets = vec![0, 1, 3, 4, 5, 6, 10, 11];
        bytes_to_utf16(text, &mut offsets);
        assert_eq!(offsets, vec![0, 1, 2, 3, 4, 5, 7, 8]);
    }

    #[test]
    fn codepoint_offsets_span_ascii_bmp_and_astral() {
        // h é l l o 🔐 x
        let text = "héllo🔐x";
        let mut offsets = vec![0, 1, 2, 3, 4, 5, 6, 7];
        codepoints_to_utf16(text, &mut offsets);
        assert_eq!(offsets, vec![0, 1, 2, 3, 4, 5, 7, 8]);
    }

    #[test]
    fn unsorted_duplicate_and_mid_scalar_offsets_are_mapped_by_value() {
        let text = "🔐a";
        // Byte 1, 2, and 3 land inside the astral scalar: they map to the
        // scalar that follows (UTF-16 unit 2). The scalar's start at byte 0
        // maps to UTF-16 unit 0.
        let mut bytes = vec![5, 0, 2, 2, 1, 3];
        bytes_to_utf16(text, &mut bytes);
        assert_eq!(bytes, vec![3, 0, 2, 2, 2, 2]);
        // An offset past the last scalar maps to the total length.
        let mut scalars = vec![9, 2, 0, 1];
        codepoints_to_utf16(text, &mut scalars);
        assert_eq!(scalars, vec![3, 3, 0, 2]);
    }

    #[test]
    fn fold_origins_expand_to_source_code_units() {
        // The `minimal` fold drops the zero-width space between the emoji and
        // the word: folded scalar -> source scalar is [0, 2, 3, 4, 5, 6, 7],
        // and the source scalar 2 sits after the emoji's two code units and
        // the dropped space's one. Each folded code unit maps to its source
        // scalar's whole range, so the emoji's two units share start 0.
        let source = "🔐\u{200B}secret";
        let folded = "🔐secret";
        let origins = fold_origins_to_utf16(source, folded, &[0, 2, 3, 4, 5, 6, 7], None);
        assert_eq!(origins.starts, vec![0, 0, 3, 4, 5, 6, 7, 8]);
        assert_eq!(origins.ends, Some(vec![2, 2, 4, 5, 6, 7, 8, 9]));
        assert_eq!(origins.starts.len(), utf16_len(folded));
        assert_eq!(origins.ends.as_ref().map(Vec::len), Some(utf16_len(folded)));
    }

    #[test]
    fn fold_origins_skip_the_dropped_scalar_in_source_units() {
        let source = "a\u{200B}b";
        let folded = "ab";
        let origins = fold_origins_to_utf16(source, folded, &[0, 2], None);
        assert_eq!(origins.starts, vec![0, 2]);
        // Every kept source scalar is one code unit, so `start + 1` is exact.
        assert_eq!(origins.ends, None);
    }

    #[test]
    fn fold_origins_carry_ends_only_for_astral_source_scalars() {
        // NFKC maps astral U+1D400 to the BMP `A`: one folded code unit, but the
        // source scalar is two, so the end map is what keeps a span off a lone
        // surrogate.
        let origins = fold_origins_to_utf16("𝐀", "A", &[0], None);
        assert_eq!(origins.starts, vec![0]);
        assert_eq!(origins.ends, Some(vec![2]));

        // NFKC expands `ﬁ` to `fi`: two folded code units, one BMP source.
        let origins = fold_origins_to_utf16("ﬁ", "fi", &[0, 0], None);
        assert_eq!(origins.starts, vec![0, 0]);
        assert_eq!(origins.ends, None);

        // An astral source scalar after BMP ones backfills their ends before
        // carrying the astral range.
        let origins = fold_origins_to_utf16("x𝐀", "xA", &[0, 1], None);
        assert_eq!(origins.starts, vec![0, 1]);
        assert_eq!(origins.ends, Some(vec![1, 3]));

        // ASCII fast path, including past-end clamping.
        assert_eq!(
            fold_origins_to_utf16("a\tb", "ab", &[0, 2], None).starts,
            vec![0, 2]
        );
        assert_eq!(
            fold_origins_to_utf16("ab", "ab", &[0, 5], None).starts,
            vec![0, 2]
        );
    }

    #[test]
    fn a_collapsed_run_maps_to_its_whole_source_in_utf16() {
        // `a  b` folded with `collapse_whitespace` is `a b`: the retained space
        // covers source scalars 1..3, so its folded code unit ends at 3.
        let origins = fold_origins_to_utf16("a  b", "a b", &[0, 1, 3], Some(&[1, 3, 4]));
        assert_eq!(origins.starts, vec![0, 1, 3]);
        assert_eq!(origins.ends, Some(vec![1, 3, 4]));

        // With an astral scalar before the run, every entry moves into UTF-16
        // space: the emoji is two code units, so the run starts after them.
        let origins = fold_origins_to_utf16("🔐  b", "🔐 b", &[0, 1, 3], Some(&[1, 3, 4]));
        assert_eq!(origins.starts, vec![0, 0, 2, 4]);
        assert_eq!(origins.ends, Some(vec![2, 2, 4, 5]));
    }

    #[test]
    fn remap_spans_handles_empty_ascii_and_non_ascii() {
        let mut empty: Vec<(usize, usize)> = Vec::new();
        remap_byte_spans("🔐a", &mut empty, |s| (&mut s.0, &mut s.1));
        remap_codepoint_spans("🔐a", &mut empty, |s| (&mut s.0, &mut s.1));

        let mut ascii = vec![(0, 2), (1, 9)];
        remap_byte_spans("abc", &mut ascii, |s| (&mut s.0, &mut s.1));
        assert_eq!(ascii, vec![(0, 2), (1, 3)]);

        let mut byte_spans = vec![(0, 4), (4, 5)];
        remap_byte_spans("🔐a", &mut byte_spans, |s| (&mut s.0, &mut s.1));
        assert_eq!(byte_spans, vec![(0, 2), (2, 3)]);

        let mut cp_spans = vec![(0, 1), (1, 2)];
        remap_codepoint_spans("🔐a", &mut cp_spans, |s| (&mut s.0, &mut s.1));
        assert_eq!(cp_spans, vec![(0, 2), (2, 3)]);
    }

    #[test]
    fn astral_mid_offsets_widen_only_mid_surrogate_endpoints() {
        assert_eq!(utf16_len_and_astral_mids("plain"), (5, vec![]));
        assert_eq!(utf16_len_and_astral_mids("café日本語"), (7, vec![]));

        // a(0) 😀(1..3) b(3) 🔐(4..6)
        let (len, mids) = utf16_len_and_astral_mids("a😀b🔐");
        assert_eq!(len, 6);
        assert_eq!(mids, vec![2, 5]);

        // Scalar-aligned spans pass through unchanged; split endpoints widen.
        assert_eq!(snap_utf16_span(&mids, 0, 1), (0, 1));
        assert_eq!(snap_utf16_span(&mids, 1, 3), (1, 3));
        assert_eq!(snap_utf16_span(&mids, 1, 2), (1, 3));
        assert_eq!(snap_utf16_span(&mids, 2, 3), (1, 3));
        assert_eq!(snap_utf16_span(&mids, 0, 2), (0, 3));
        assert_eq!(snap_utf16_span(&mids, 2, 4), (1, 4));
        assert_eq!(snap_utf16_span(&mids, 2, 5), (1, 6));
    }
}
