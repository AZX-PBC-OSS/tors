//! The bare JWS compact token lane (`jwt_tokens`).

use std::borrow::Cow;

use memchr::memmem;

use crate::char_class_impl::is_python_word;

use super::spans::splice_edits;

/// The base64url alphabet a JWS segment is spelled in.
fn is_jwt_seg_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-')
}

/// Wordness of a JWS segment byte (`[A-Za-z0-9_]`; the only non-word class
/// byte is `-`, which is what the trailing-boundary rule turns on).
fn is_jwt_word(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Whether `\b` holds at `end` inside the third JWS segment.
fn jwt_end_boundary(text: &str, end: usize) -> bool {
    let bytes = text.as_bytes();
    let prev = is_jwt_word(bytes[end - 1]);
    if end == bytes.len() {
        return prev;
    }
    prev != text[end..].chars().next().is_some_and(is_python_word)
}

/// The JWS match at `start` (which is known to hold `eyJ`): `Ok(end)` on a
/// match, `Err(resume)` with the first position a later candidate can
/// still start at. A failed candidate's run walk is charged once because
/// `resume` is its end, which keeps a `eyJ`-flood linear.
fn jwt_match_at(text: &str, start: usize) -> Result<usize, usize> {
    let bytes = text.as_bytes();
    let mut i = start + 3;
    let seg1 = i;
    while i < bytes.len() && is_jwt_seg_byte(bytes[i]) {
        i += 1;
    }
    if i - seg1 < 10 || bytes.get(i) != Some(&b'.') {
        return Err(i);
    }
    let dot1 = i;
    let seg2 = dot1 + 1;
    if !bytes[seg2..].starts_with(b"eyJ") {
        return Err(dot1);
    }
    let mut j = seg2 + 3;
    let seg2_start = j;
    while j < bytes.len() && is_jwt_seg_byte(bytes[j]) {
        j += 1;
    }
    if j - seg2_start < 10 || bytes.get(j) != Some(&b'.') {
        return Err(j);
    }
    let seg3 = j + 1;
    let mut k = seg3;
    while k < bytes.len() && is_jwt_seg_byte(bytes[k]) {
        k += 1;
    }
    if k - seg3 < 10 {
        return Err(k);
    }
    // The third segment is greedy, then the trailing `\b` backtracks: the
    // longest end that holds is the run end (when the following char is a
    // non-word), else the last word-class flip inside the run (a `-`
    // boundary). Both are O(1) after the one forward walk.
    if jwt_end_boundary(text, k) {
        return Ok(k);
    }
    let mut flip = None;
    for e in seg3 + 1..k {
        if is_jwt_word(bytes[e - 1]) != is_jwt_word(bytes[e]) {
            flip = Some(e);
        }
    }
    match flip {
        Some(e) if e >= seg3 + 10 => Ok(e),
        _ => Err(k),
    }
}

/// Mask bare JWS compact tokens (`\beyJ…\.eyJ…\.…\b`). The strict segment
/// grammar is what keeps three-label hostnames (`a.eyJb.c.example`) from
/// matching: the first two segments start with the base64url spelling of
/// `{"`; the signature segment uses the same alphabet without that head.
pub(super) fn mask_jwt_tokens_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    let mut skip_until = 0usize;
    for start in memmem::find_iter(bytes, b"eyJ") {
        if start < cursor || start < skip_until {
            continue;
        }
        if start > 0
            && text[..start]
                .chars()
                .next_back()
                .is_some_and(is_python_word)
        {
            continue;
        }
        match jwt_match_at(text, start) {
            Ok(end) => {
                edits.push((start, end));
                cursor = end;
            }
            Err(resume) => skip_until = skip_until.max(resume),
        }
    }
    edits
}

pub(super) fn mask_jwt_tokens(text: &str) -> Cow<'_, str> {
    splice_edits(text, &mask_jwt_tokens_edits(text), "***")
}
