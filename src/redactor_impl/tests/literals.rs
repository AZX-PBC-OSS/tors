use super::*;

// --- literals -----------------------------------------------------------

#[test]
fn literals_match_a_runtime_set_and_report_each_occurrence() {
    let redactor = compile(vec![literals("known", &["alpha-secret", "beta-secret"])]);
    let text = "x alpha-secret y beta-secret z";
    assert_eq!(scrub(&redactor, text), "x *** y *** z");
    assert_eq!(
        redactor.find_spans(text, true).expect("runs"),
        vec![
            SpanInfo {
                start: 2,
                end: 14,
                rule: "known".to_owned(),
                label: "known".to_owned(),
            },
            SpanInfo {
                start: 17,
                end: 28,
                rule: "known".to_owned(),
                label: "known".to_owned(),
            },
        ]
    );
    let report = redactor.scrub_report(text).expect("runs");
    assert_eq!(report.text, "x *** y *** z");
    assert_eq!(report.counts, vec![("known".to_owned(), 2)]);
    assert!(redactor.contains(text).expect("runs"));
    assert!(!redactor.contains("nothing here").expect("runs"));
}

#[test]
fn literals_present_each_start_longest_first() {
    // Aho-Corasick reports matches by ascending end, which would present
    // `foo` (ending at 3) before `foo_bar` (ending at 7) and leave both as
    // survivors. Each start is presented longest first instead, so the
    // contained spelling is suppressed rather than reported beside it.
    let redactor = compile(vec![literals("known", &["foo", "foo_bar"])]);
    assert_eq!(
        redactor.find_spans("foo_bar", false).expect("runs"),
        vec![SpanInfo {
            start: 0,
            end: 7,
            rule: "known".to_owned(),
            label: "known".to_owned(),
        }]
    );
    assert_eq!(scrub(&redactor, "foo_bar foo"), "*** ***");
    // Widely separated matches are still reported when the horizon drains
    // the earlier start before the later hit arrives.
    let spread = format!("foo{}foo_bar", "x".repeat(40));
    assert_eq!(
        scrub(&redactor, &spread),
        format!("***{}***", "x".repeat(40))
    );
    // A match that starts inside another but extends past it is a partial
    // overlap, not a containment: it survives and the union is the whole
    // span.
    let overlapping = compile(vec![literals("known", &["foo", "o_bar"])]);
    assert_eq!(scrub(&overlapping, "foo_bar"), "***");
}

#[test]
fn literal_horizon_bounds_pending_starts_on_match_dense_input() {
    let nested = ["a", "aa", "aaa", "aaaa", "aaaaa", "aaaaaa", "aaaaaaa"];
    let redactor = compile(vec![literals("known", &nested)]);
    let RuleKind::Literals(scan) = &redactor.rules[0].kind else {
        panic!("expected literal scan");
    };
    assert_eq!(scan.max_literal_bytes, 7);

    let text = "a".repeat(10_000);
    let mut peak_pending = 0usize;
    let mut emitted = 0usize;
    let mut last_start = 0usize;
    literal_candidates_with_pending_hook(
        scan,
        &text,
        0,
        false,
        &mut |candidate| {
            assert!(candidate.start >= last_start);
            last_start = candidate.start;
            emitted += 1;
            Verdict::Keep
        },
        |pending_len| {
            peak_pending = peak_pending.max(pending_len);
        },
    );
    // Deleting or inverting the mid-scan horizon drain lets `pending` grow
    // to all 10,000 starts instead of staying inside the active window.
    assert!(
        peak_pending <= scan.max_literal_bytes + 1,
        "peak pending starts {peak_pending} exceeded horizon bound {}",
        scan.max_literal_bytes + 1
    );
    assert_eq!(emitted, 10_000 * 7 - 21);
}

#[test]
fn literals_a_rejected_longer_literal_never_hides_a_shorter_one() {
    // The exemption declares `foo_bar` safe, not the `foo` inside it: a
    // non-consuming rejection leaves the shorter literal enumerable.
    let mut allowed = literals("known", &["foo", "foo_bar"]);
    allowed.allow_exact = vec!["foo_bar".to_owned()];
    assert_eq!(scrub(&compile(vec![allowed]), "foo_bar"), "***_bar");

    let mut validated = literals("known", &["AB12", "ABCD"]);
    validated.validator = Some(Validator::HasDigit);
    assert_eq!(scrub(&compile(vec![validated]), "ABCD AB12"), "ABCD ***");
}

#[test]
fn literals_can_carry_a_comma_with_the_geo_validator() {
    // The one validator with a linearity constraint refuses an unbounded
    // comma-bearing capture on prefix/context/segment; a literal capture
    // is a compile-time constant, so it compiles and validates as written.
    let mut spec = literals("geo", &["1,2", "91,0"]);
    spec.validator = Some(Validator::GeoCoordinates);
    let redactor = compile(vec![spec]);
    assert_eq!(scrub(&redactor, "at 1,2 and 91,0"), "at *** and 91,0");
}

#[test]
fn literals_partial_overlaps_union_into_one_fail_closed_span() {
    let redactor = compile(vec![literals("known", &["foo_bar", "bar_baz"])]);
    assert_eq!(scrub(&redactor, "foo_bar_baz"), "***");
    assert_eq!(
        redactor.find_spans("foo_bar_baz", true).expect("runs"),
        vec![SpanInfo {
            start: 0,
            end: 11,
            rule: "known".to_owned(),
            label: "known".to_owned(),
        }]
    );
}

#[test]
fn literals_boundaries_anchor_each_occurrence() {
    let mut redactor = literals("known", &["secret"]);
    if let RuleSpecKind::Literals { left, right, .. } = &mut redactor.kind {
        *left = Boundary::Token;
        *right = Boundary::Token;
    }
    let redactor = compile(vec![redactor]);
    assert_eq!(
        scrub(&redactor, "secret secretive xsecret secret-suffix"),
        "*** secretive xsecret secret-suffix"
    );

    // The `exclude` boundary refuses a literal glued to any class member.
    let mut excluded = literals("digits", &["42"]);
    if let RuleSpecKind::Literals { left, .. } = &mut excluded.kind {
        *left = Boundary::Exclude(custom("0123456789x"));
    }
    assert_eq!(scrub(&compile(vec![excluded]), "142 42 x42"), "142 *** x42");
}

#[test]
fn literals_case_insensitive_folds_ascii_only() {
    let mut folded = literals("known", &["TeSt", "vÉ"]);
    if let RuleSpecKind::Literals {
        case_insensitive, ..
    } = &mut folded.kind
    {
        *case_insensitive = true;
    }
    let redactor = compile(vec![folded]);
    assert_eq!(scrub(&redactor, "test TEST vé VÉ"), "*** *** vé ***");
}

#[test]
fn literals_automaton_is_a_contiguous_nfa() {
    // The automaton kind is a memory contract, not an implementation
    // detail: a dense DFA's table is sized for every byte in every state,
    // which a runtime literal set must not be allowed to allocate.
    let redactor = compile(vec![literals("known", &["alpha-secret", "beta-secret"])]);
    match &redactor.rules[0].kind {
        RuleKind::Literals(scan) => {
            assert_eq!(scan.automaton.kind(), AhoCorasickKind::ContiguousNFA);
            assert_eq!(scan.max_literal_bytes, "alpha-secret".len());
        }
        other => panic!(
            "a literals rule compiled as {}",
            std::any::type_name_of_val(other)
        ),
    }
}

#[test]
fn literals_refuse_an_empty_set_and_empty_entries() {
    let empty = CompiledRedactor::compile(vec![literals("known", &[])], None, None)
        .err()
        .expect("an empty set is refused");
    assert!(empty.message().contains("literals must be non-empty"));
    let blank = CompiledRedactor::compile(vec![literals("known", &["a", ""])], None, None)
        .err()
        .expect("an empty entry is refused");
    assert!(
        blank
            .message()
            .contains("literal entries must be non-empty")
    );
}

#[test]
fn literals_charge_the_spec_budget_before_deduplication() {
    // Two 40 KiB spellings deduplicate to one, but the budget weighs the
    // configured set as written: 80 KiB is past `MAX_SPEC_BYTES`.
    let long = "a".repeat(40_000);
    let doubled = CompiledRedactor::compile(
        vec![literals("known", &[long.as_str(), long.as_str()])],
        None,
        None,
    )
    .err()
    .expect("a doubled literal set is over budget");
    assert!(doubled.message().contains("budget"));
    // One spelling of the same size compiles, and deduplication keeps a
    // repeated set a single pattern.
    let single = compile(vec![literals("known", &[long.as_str()])]);
    assert_eq!(single.find_spans("x", false).expect("runs"), Vec::new());
    let repeated = compile(vec![literals("known", &["ab", "ab", "abc"])]);
    assert_eq!(scrub(&repeated, "abc ab"), "*** ***");
}

#[test]
fn literals_define_no_capture_so_mask_capture_is_refused() {
    let mut spec = literals("known", &["foo"]);
    spec.replace = Some(Replace::MaskCapture("***".to_owned()));
    let error = CompiledRedactor::compile(vec![spec], None, None)
        .err()
        .expect("mask_capture needs a capture");
    assert!(error.message().contains("mask_capture"));
}

#[test]
fn literals_are_detected_through_an_evasion_fold() {
    let redactor = compile(vec![literals("known", &["alphasecret"])]);
    let text = "alpha\u{200b}secret";
    assert_eq!(scrub(&redactor, text), text);
    let folded = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("runs");
    assert_eq!(folded, "***");
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs")
    );
}

#[test]
fn literals_allowlists_read_the_original_lane_in_a_folded_scan() {
    // The fold reveals the literal; the exemption reads the candidate
    // projected back onto the original text, so the invisible-joined
    // spelling is the one an operator can exempt.
    let mut spec = literals("known", &["abc"]);
    spec.allow_exact = vec!["a\u{200b}bc".to_owned()];
    let redactor = compile(vec![spec]);
    let text = "a\u{200b}bc";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs"),
        text
    );
    assert!(
        !redactor
            .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs")
    );
}
