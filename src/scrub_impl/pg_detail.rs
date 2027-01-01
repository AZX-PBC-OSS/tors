//! The PostgreSQL `DETAIL:` passes of the `pg_detail_lines` rule: the
//! real-newline line drop and the repr-escaped run drop, sharing the
//! ExceptionGroup gutter grammar the userinfo passes anchor on.

use std::borrow::Cow;

use memchr::{memchr, memmem, memrchr};

use crate::char_class_impl::is_python_space;

use super::spans::splice_edits;

/// Drop every real-newline line whose content starts with the ExceptionGroup
/// gutter run — repetitions of (spaces/tabs, one `|` or `+`, spaces/tabs) —
/// then optional spaces/tabs and the literal `DETAIL:` — the whole line to
/// (not including) its newline, so a blank line is left behind; a CRLF line's
/// `\r` is part of the deleted content (`.` consumes it). Byte-identical to
/// `re.compile(r"^(?:[ \t]*[|+][ \t]*)*[ \t]*DETAIL:.*$", re.MULTILINE)
/// .sub("", text)`.
///
/// The gutter group: `traceback.format_exception` indents every
/// line of an `ExceptionGroup`/`except*` sub-exception with repeated `| `
/// markers (and `+` on the group's own header/separator lines), one layer
/// per nesting level, so a DETAIL line inside a grouped exception reads
/// `"    +   | DETAIL: row-848"` and the bare `^[ \t]*` anchor never
/// reached past the marker. The walk is the group grammar directly: skip
/// whitespace, take a gutter char, repeat — a gutter char may only follow
/// whitespace, so `DETAIL: a|b`'s interior `|` (no whitespace before it,
/// inside the line's payload) can never be part of a prefix, and the
/// prefix is consumed only when the walk lands on `DETAIL:` — a header
/// line such as `  | ExceptionGroup: ...` does not start with `DETAIL:`
/// and is not touched.
pub(super) fn drop_detail_lines_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut line_start = 0usize;
    loop {
        let line_end = memchr(b'\n', &bytes[line_start..]).map_or(bytes.len(), |i| line_start + i);
        let mut prefix = line_start;
        loop {
            while prefix < line_end && matches!(bytes[prefix], b' ' | b'\t') {
                prefix += 1;
            }
            if prefix < line_end && matches!(bytes[prefix], b'|' | b'+') {
                prefix += 1;
            } else {
                break;
            }
        }
        while prefix < line_end && matches!(bytes[prefix], b' ' | b'\t') {
            prefix += 1;
        }
        if text[prefix..line_end].starts_with("DETAIL:") {
            edits.push((line_start, line_end));
        }
        if line_end == bytes.len() {
            break;
        }
        line_start = line_end + 1;
    }
    edits
}

pub(super) fn drop_detail_lines(text: &str) -> Cow<'_, str> {
    splice_edits(text, &drop_detail_lines_edits(text), "")
}

/// The first index of `[line_start, line_end]`'s trailing Python-whitespace
/// run: everything from it to the line's end is `\s`, so a `\s*` that
/// starts at or after it reaches the `$` (the newline or end of text) and
/// the closing-quote lookahead alternative succeeds. `line_end` itself
/// when the line has no trailing whitespace.
fn trailing_ws_start(text: &str, line_start: usize, line_end: usize) -> usize {
    let mut start = line_end;
    for (i, c) in text[line_start..line_end].char_indices().rev() {
        if is_python_space(c) {
            start = line_start + i;
        } else {
            break;
        }
    }
    start
}

/// If `bytes[pos..]` begins a repr-escaped PostgreSQL `DETAIL:` marker
/// (`(?:\\r)?\\n(?:[ \t]*[|+][ \t]*)*[ \t]*DETAIL:`, equivalently
/// `(?:\\r)?\\n[ \t|+]*DETAIL:`), return the byte offset immediately after
/// `DETAIL:`.
///
/// Shared by [`drop_detail_escaped_edits`] and [`mask_uri_userinfo_edits`] so
/// both passes recognize the exact same ExceptionGroup gutter grammar:
/// `traceback`'s grouped exceptions indent every sub-exception line with
/// repeated `| ` markers (and `+` on the group's own header/separator lines),
/// so a repr-flattened DETAIL run reads `...\\n    +   | DETAIL: row-848`.
pub(super) fn escaped_detail_prefix_end(bytes: &[u8], pos: usize) -> Option<usize> {
    let mut i = if bytes[pos..].starts_with(b"\\r\\n") {
        pos + 4
    } else if bytes[pos..].starts_with(b"\\n") {
        pos + 2
    } else {
        return None;
    };
    while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'|' | b'+') {
        i += 1;
    }
    bytes[i..]
        .starts_with(b"DETAIL:")
        .then_some(i + b"DETAIL:".len())
}

/// Drop the `repr()`-flattened DETAIL runs: from a literal `\n` (or
/// `\r\n`) separator, through the ExceptionGroup gutter run and the
/// literal `DETAIL:`, up to — not including — the first position where the
/// chain's
/// lookahead succeeds: another escaped separator, or the repr tail (a
/// quote, then the run of `)`/`]` closers `repr()` ends with — `')` plain,
/// `')])` inside an ExceptionGroup's list — with only whitespace to the
/// end of the line), or — the FAIL-CLOSED leg —
/// the end of the line itself. The run cannot cross a real newline (`.`
/// does not match one), so a run with no delimiter at all scrubs through
/// end of line: a delimiter miss must delete more text, never less of the
/// secret (the consumer chain's own stated policy). Byte-identical to
/// `re.compile(r"(?:\\r)?\\n(?:[ \t]*[|+][ \t]*)*[ \t]*DETAIL:.*?(?=(?:\\r)?\\n|['\"][)\]]*\s*$|$)",
/// re.MULTILINE).sub("", text)` — the gutter run is `drop_detail_lines`'s
/// own prefix, so one grouped-exception rendering scrubs identically in
/// both spellings.
///
/// The lazy run stops at the FIRST lookahead hit; it cannot cross the
/// line's real newline. `$` in MULTILINE matches before a real newline
/// and at end of text, and `\s*` inside the closing alternative cannot
/// cross a real newline either without landing on another `$` position —
/// both reduce to "everything between the closer run and the line's real
/// newline is whitespace", the form the scan checks. Alternatives are
/// tried at every position in the chain's order (escaped separator, then
/// closer run, then line end), which is the lazy-quantifier contract.
///
/// Linear in the input — the contract this pass's needle loop owes the
/// scrub API, and the war story behind the line-state memo below. The
/// terminator scan needs three per-LINE values: the line's end (the run
/// cannot cross it), its start, and its trailing-whitespace run's start
/// (the quote lookahead's `\s*$` reach). The naive spelling recomputed all
/// three per needle — but the needles are not per-line: a flattened
/// traceback line can carry thousands of `\nDETAIL:` needles, and on that
/// one-line shape each recomputation is a full-line scan (the `memchr`
/// runs to the text's end, the `memrchr` to its start: quadratic, ~480ms
/// without memoization on 704KB of chained needles where the chain's own lazy scan
/// takes ~11ms) while a long trailing-whitespace run adds a per-needle
/// backward walk over the same M chars (K·M). Byte-identity hid the whole
/// cliff — the differential suite was green throughout — which on a scrub
/// API is the worst kind of bug: nothing fails, the attacker-shaped log
/// line just stops being answerable.
///
/// The memo is exact, not approximate, so match semantics are untouched:
/// needles arrive sorted, and a needle that passes the `DETAIL:` check
/// owns a needle/spaces/`DETAIL:` region holding no other needle's
/// backslash, so content positions strictly increase — a memoized
/// `line_end` (the first `\n` at or after an earlier content position in
/// the same line) is therefore also the first `\n` at or after any later
/// content position still inside it, and reusing `(line_start, line_end,
/// ws_start)` while `content <= line_end` yields exactly the values the
/// per-needle recomputation would produce. Recompute windows —
/// `[prev_line_end, content)` for the start, `[content, line_end)` for
/// the end — tile the text disjointly, so every byte of line state is
/// scanned O(1) times total: the chain's own linearity class, pinned by
/// the parity suite's needle-chain lane and its timing cell.
pub(super) fn drop_detail_escaped_edits(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut edits: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0usize;
    // The line state every needle's terminator scan consults, carried
    // across the needle run instead of recomputed per needle: the
    // (line_start, line_end) of the line holding the last needle's
    // content, and that line's trailing-ws start once a quote candidate
    // has first needed it. Valid to reuse while the current needle's
    // content lies inside the memoized line (see the doc above for why
    // that reuse is exact); reset per line crossing, the ws memo with it.
    let mut line: Option<(usize, usize)> = None;
    let mut ws_memo: Option<usize> = None;
    for nl in memmem::find_iter(text.as_bytes(), b"\\n") {
        // `nl` is the backslash of a literal `\n`. A literal `\r` directly
        // before it is consumed too: the chain's earliest-start preference
        // makes the match begin at the `\r` whenever the pair is there.
        let start = if nl >= 2 && &bytes[nl - 2..nl] == b"\\r" {
            nl - 2
        } else {
            nl
        };
        if start < cursor {
            continue;
        }
        let Some(content) = escaped_detail_prefix_end(bytes, start) else {
            continue;
        };
        // The lazy run stops at the first lookahead hit; it cannot cross
        // the line's real newline. Same line as the memo (content inside
        // the memoized line): reuse. A later line (content past the
        // memoized end — a real `\n` was crossed): recompute, with the
        // backward start-scan bounded by the newline the memo already
        // proved, so the recompute windows stay disjoint.
        let (line_start, line_end) = match line {
            Some(cached) if content <= cached.1 => cached,
            prev => {
                let line_end =
                    memchr(b'\n', &bytes[content..]).map_or(bytes.len(), |k| content + k);
                let line_start = match prev {
                    Some((_, prev_end)) => memrchr(b'\n', &bytes[prev_end + 1..content])
                        .map_or(prev_end + 1, |k| prev_end + k + 2),
                    None => memrchr(b'\n', &bytes[..content]).map_or(0, |k| k + 1),
                };
                ws_memo = None; // a new line's trailing-ws run is a new value
                line = Some((line_start, line_end));
                (line_start, line_end)
            }
        };
        let mut q = content;
        let mut terminator = None;
        while q <= line_end {
            // Alternative 1: an escaped separator begins here (`\n`, or
            // `\r\n` whose `\r` the lookahead's optional also accepts).
            if bytes.get(q..q + 2) == Some(b"\\n") || bytes.get(q..q + 4) == Some(b"\\r\\n") {
                terminator = Some(q);
                break;
            }
            // Alternative 2: a quote, then the `)`/`]` closer run a repr's
            // tail is made of (`')` plain, `')])` inside an ExceptionGroup's
            // list, one more `])` per nesting level), then whitespace only
            // up to the end of the line. The run is maximal: a shorter run
            // would put a `)`/`]` (not `\s`, not a `$` position) where the
            // alternative needs `\s*$` to start or hold, so backtracking
            // can never prefer one. When the run is there the without-run
            // path would need a closer char itself to be `\s`, so testing
            // past the run (when present) is the whole backtracking.
            if matches!(bytes.get(q), Some(b'\'') | Some(b'"')) {
                let mut after_closers = q + 1;
                while matches!(bytes.get(after_closers), Some(b')') | Some(b']')) {
                    after_closers += 1;
                }
                let ws_start =
                    *ws_memo.get_or_insert_with(|| trailing_ws_start(text, line_start, line_end));
                if after_closers >= ws_start {
                    terminator = Some(q);
                    break;
                }
            }
            // Alternative 3, the fail-closed leg: the end of the line
            // itself (`$`: before the real newline, or end of text — the
            // positions `q` reaches exactly, `.` not matching a newline
            // and `line_end` being a char boundary). A delimiter miss
            // scrubs through end of line; see the doc above.
            if q == line_end {
                terminator = Some(q);
                break;
            }
            q += text[q..].chars().next().map_or(1, char::len_utf8);
        }
        // The fail-closed leg makes the line end itself a terminator, so
        // the walk above cannot fall out empty (q advances by whole chars
        // and lands exactly on line_end); the `else` is kept loud anyway.
        let Some(q) = terminator else { continue };
        edits.push((start, q));
        cursor = q;
    }
    edits
}

pub(super) fn drop_detail_escaped(text: &str) -> Cow<'_, str> {
    splice_edits(text, &drop_detail_escaped_edits(text), "")
}
