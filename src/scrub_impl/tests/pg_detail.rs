use super::*;

#[test]
fn detail_lines_drop_content_keep_newline() {
    assert_eq!(
        scrub("duplicate key\nDETAIL:  Key (id)=(9) exists.", RuleSet::ALL),
        "duplicate key\n"
    );
    assert_eq!(
        scrub("duplicate key\r\nDETAIL: v\r\nHINT: x", RuleSet::ALL),
        "duplicate key\r\n\nHINT: x"
    );
    assert_eq!(scrub("\t DETAIL: v\nnext", RuleSet::ALL), "\nnext");
    assert_eq!(scrub("DETAIL: x\ny", RuleSet::ALL), "\ny");
    assert_eq!(scrub("x\nDETAIL: tail", RuleSet::ALL), "x\n");
    assert_eq!(
        scrub("detail: v\nDETAILX: w", RuleSet::ALL),
        "detail: v\nDETAILX: w"
    );
}

#[test]
fn detail_escaped_pinned_edges() {
    assert_eq!(
        scrub(
            "PostgresError('msg\\nDETAIL:  Key (id)=(9) exists.')",
            RuleSet::ALL
        ),
        "PostgresError('msg')"
    );
    assert_eq!(
        scrub("PostgresError('msg\\r\\nDETAIL: secret')", RuleSet::ALL),
        "PostgresError('msg')"
    );
    assert_eq!(
        scrub("E('a\\nDETAIL: one\\nDETAIL: two')", RuleSet::ALL),
        "E('a')"
    );
    assert_eq!(
        scrub("E('a\\nDETAIL: Key (x)=('val') exists.')", RuleSet::ALL),
        "E('a')"
    );
    // The fail-closed leg: a delimiter miss scrubs THROUGH END OF LINE —
    // both unterminated cases (no closing quote; real-newline termination
    // without a quote) are subsumed by the bare `$` lookahead leg.
    assert_eq!(scrub("E('a\\nDETAIL: leaks", RuleSet::ALL), "E('a");
    assert_eq!(
        scrub("E('a\\nDETAIL: leaks\nnext", RuleSet::ALL),
        "E('a\nnext"
    );
    // A quote not at end of line is not a terminator either — the run
    // continues past it and the fail-closed leg takes the line end.
    assert_eq!(scrub("E('a\\nDETAIL: v')  tail", RuleSet::ALL), "E('a");
    // The `)`/`]` closer RUN a nested repr ends with (`')` plain,
    // `')])` inside an ExceptionGroup's list, one more `])` per
    // nesting level); a `]` before the quote is payload, consumed.
    assert_eq!(scrub("E('m\\nDETAIL: v')])", RuleSet::ALL), "E('m')])");
    assert_eq!(scrub("E('m\\nDETAIL: v]')", RuleSet::ALL), "E('m')");
    assert_eq!(scrub("E('m\\nDETAIL: v)]')", RuleSet::ALL), "E('m')");
    assert_eq!(scrub("E('m\\nDETAIL: v')])')", RuleSet::ALL), "E('m')");
    // Trailing gutter text inside the payload does not terminate it,
    // and with no quote-closer at EOL the fail-closed leg takes the
    // line end.
    assert_eq!(scrub("E('m\\nDETAIL: v|x", RuleSet::ALL), "E('m");
    // Real tab prefix consumed; literal `\t` is not a prefix.
    assert_eq!(scrub("E('a\\n\tDETAIL: v')", RuleSet::ALL), "E('a')");
    assert_eq!(
        scrub("E('a\\n\\tDETAIL: v')", RuleSet::ALL),
        "E('a\\n\\tDETAIL: v')"
    );
    // Trailing-whitespace and real-newline terminations.
    assert_eq!(
        scrub("E('a\\nDETAIL: v')  \nnext", RuleSet::ALL),
        "E('a')  \nnext"
    );
    assert_eq!(
        scrub("E('a\\nDETAIL: v')\nnext", RuleSet::ALL),
        "E('a')\nnext"
    );
}

#[test]
fn detail_lines_absorb_the_exception_group_gutters() {
    // The `(?:[ \t]*[|+][ \t]*)*` gutter group — one `| `/`+ `
    // layer per ExceptionGroup nesting level.
    assert_eq!(scrub("    +   | DETAIL: row-848", RuleSet::ALL), "");
    assert_eq!(scrub("  | DETAIL: v\nnext", RuleSet::ALL), "\nnext");
    assert_eq!(scrub("+\t+ DETAIL: v", RuleSet::ALL), "");
    assert_eq!(scrub("||DETAIL: v", RuleSet::ALL), "");
    assert_eq!(scrub("\t | \t + DETAIL: v", RuleSet::ALL), "");
    // A header line that is not a DETAIL line is untouched; an interior
    // gutter with no whitespace before it is not a prefix.
    assert_eq!(
        scrub("  | ExceptionGroup: x\n", RuleSet::ALL),
        "  | ExceptionGroup: x\n"
    );
    assert_eq!(scrub("DETAIL: a|b", RuleSet::ALL), "");
    assert_eq!(scrub("x | DETAIL: v", RuleSet::ALL), "x | DETAIL: v");
}

#[test]
fn the_escaped_pass_absorbs_the_exception_group_gutters() {
    // The repr()-flattened twin of the gutter rule: a grouped
    // exception's DETAIL run sits behind the same `| `/`+ ` layers,
    // so the escaped pass must skip them too or the whole run (and
    // the secret it quotes) survives.
    assert_eq!(
        scrub("E('a\\n| | DETAIL: row-848')", RuleSet::ALL),
        "E('a')"
    );
    assert_eq!(scrub("E('a\\n+ DETAIL: v')", RuleSet::ALL), "E('a')");
    assert_eq!(
        scrub(
            "E('a\\n    +   | DETAIL: Key (k)=(v) exists.')",
            RuleSet::ALL
        ),
        "E('a')"
    );
    // The CRLF spelling consumes the `\r` with the separator, the
    // gutter run after it.
    assert_eq!(scrub("E('a\\r\\n  | DETAIL: v')", RuleSet::ALL), "E('a')");
    // A gutter run with no `DETAIL:` behind it is prose, untouched.
    assert_eq!(
        scrub("E('a\\n  | not-a-detail')", RuleSet::ALL),
        "E('a\\n  | not-a-detail')"
    );
}
