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

/// Expand per-scalar fold origins into per-UTF-16-code-unit origins.
///
/// `origins[k]` is the source scalar index that folded scalar `k` came from
/// (`fold_impl::Folded::origins`); the result has one entry per UTF-16 code
/// unit of `folded`, each the source's UTF-16 code-unit index. The fold modes
/// this crate ships only delete whole scalars — a kept scalar is byte-for-byte
/// its source scalar, so a folded astral scalar's two code units map to the
/// source astral scalar's two code units, in order.
///
/// # Panics
///
/// Debug builds assert the `fold_impl` invariant `origins.len()` ==
/// `folded.chars().count()`. The production caller obtains both from the same
/// core result; caller-supplied wire documents are validated separately by
/// [`crate::core::unfold_spans_json`].
#[must_use]
pub fn fold_origins_to_utf16(source: &str, folded: &str, origins: &[usize]) -> Vec<usize> {
    debug_assert_eq!(
        origins.len(),
        folded.chars().count(),
        "one origin per folded scalar"
    );
    if source.is_ascii() && folded.is_ascii() {
        let len = source.len();
        return origins
            .iter()
            .take(folded.len())
            .map(|&origin| origin.min(len))
            .collect();
    }
    let mut out = Vec::with_capacity(utf16_len(folded));
    if origins.is_sorted() {
        let mut source_chars = source.chars();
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
            out.push(src_utf16);
            if folded_char.len_utf16() == 2 {
                out.push(src_utf16 + 1);
            }
        }
        return out;
    }
    let mut source_offsets = origins.to_vec();
    codepoints_to_utf16(source, &mut source_offsets);
    for (&origin, folded_char) in source_offsets.iter().zip(folded.chars()) {
        out.push(origin);
        if folded_char.len_utf16() == 2 {
            out.push(origin + 1);
        }
    }
    out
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
        // the dropped space's one.
        let source = "🔐\u{200B}secret";
        let folded = "🔐secret";
        let origins = fold_origins_to_utf16(source, folded, &[0, 2, 3, 4, 5, 6, 7]);
        assert_eq!(origins, vec![0, 1, 3, 4, 5, 6, 7, 8]);
        assert_eq!(origins.len(), utf16_len(folded));
    }

    #[test]
    fn fold_origins_skip_the_dropped_scalar_in_source_units() {
        let source = "a\u{200B}b";
        let folded = "ab";
        assert_eq!(fold_origins_to_utf16(source, folded, &[0, 2]), vec![0, 2]);
    }

    #[test]
    fn fold_origins_cover_ascii_fast_path_and_unsorted_fallback() {
        // Pure ASCII fast path (including past-end clamping).
        assert_eq!(fold_origins_to_utf16("a\tb", "ab", &[0, 2]), vec![0, 2]);
        assert_eq!(fold_origins_to_utf16("ab", "ab", &[0, 5]), vec![0, 2]);
        // Unsorted origins fall back to codepoints_to_utf16 and preserve astral expansion.
        assert_eq!(fold_origins_to_utf16("🔐ab", "b🔐", &[2, 0]), vec![3, 0, 1]);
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
}
