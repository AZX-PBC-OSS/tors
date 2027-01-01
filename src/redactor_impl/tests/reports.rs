use super::*;

// --- identity, reports, caps -------------------------------------------

#[test]
fn scrub_is_the_identity_object_when_nothing_fires() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "nothing sensitive here";
    let out = redactor.scrub(text).expect("runs");
    assert!(matches!(out, Cow::Borrowed(_)));
    assert_eq!(out, text);
}

#[test]
fn contains_stops_at_the_first_firing_rule() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    assert!(redactor.contains("sk-abc12345").expect("no input cap"));
    assert!(!redactor.contains("nothing here").expect("no input cap"));
}

#[test]
fn find_spans_reports_codepoint_bounds_and_both_resolution_modes() {
    let redactor = compile(vec![
        rule("outer", literal_segments(&["abcdefghij"])),
        rule("inner", literal_segments(&["fghijklmno"])),
    ]);
    let resolved = redactor.find_spans("abcdefghijklmno", true).expect("runs");
    assert_eq!(resolved.len(), 1);
    assert_eq!((resolved[0].start, resolved[0].end), (0, 15));
    let raw = redactor.find_spans("abcdefghijklmno", false).expect("runs");
    assert_eq!(raw.len(), 2);
    // Codepoints, not bytes: "é" is one codepoint and two bytes.
    let accented = compile(vec![rule("acute", literal_segments(&["é"]))]);
    let spans = accented.find_spans("é!", true).expect("runs");
    assert_eq!((spans[0].start, spans[0].end), (0, 1));
}

// --- matched labels ----------------------------------------------------

fn labelled(name: &str, label: &str, literals: &[&str]) -> RuleSpec {
    let mut spec = rule(name, literal_segments(literals));
    spec.label = Some(label.to_owned());
    spec
}

/// The sorted, deduplicated label set `find_spans(text, false)` implies:
/// the oracle `matched_labels` is defined against.
fn unresolved_span_labels(redactor: &CompiledRedactor, text: &str) -> Vec<String> {
    let mut labels: Vec<String> = redactor
        .find_spans(text, false)
        .expect("runs")
        .into_iter()
        .map(|span| span.label)
        .collect();
    labels.sort_unstable();
    labels.dedup();
    labels
}

#[test]
fn matched_labels_reports_each_firing_label_sorted_and_deduplicated() {
    // Two rules share one label: the classification names that kind once,
    // whichever of them fires.
    let redactor = compile(vec![
        labelled("z_last", "credential", &["ZED"]),
        labelled("a_first", "credential", &["ALPHA"]),
        labelled("pii", "identifier", &["4111"]),
        labelled("never", "absent", &["never-present"]),
    ]);
    assert_eq!(
        redactor.matched_labels("ALPHA 4111 ZED").expect("runs"),
        vec!["credential", "identifier"]
    );
    assert_eq!(
        redactor.matched_labels("ZED only").expect("runs"),
        vec!["credential"]
    );
    assert!(
        redactor
            .matched_labels("nothing here")
            .expect("runs")
            .is_empty()
    );
}

#[test]
fn matched_labels_defaults_to_the_rule_name_where_report_counts_keep_it() {
    let redactor = compile(vec![
        rule("sk", literal_segments(&["sk-"])),
        labelled("api_key", "credential", &["apikey-"]),
    ]);
    let text = "sk-1 and apikey-2";
    assert_eq!(
        redactor.matched_labels(text).expect("runs"),
        vec!["credential", "sk"]
    );
    // `counts` is keyed on the rule NAME: a label is the classification.
    assert_eq!(
        redactor.scrub_report(text).expect("runs").counts,
        vec![("sk".to_owned(), 1), ("api_key".to_owned(), 1)]
    );
}

#[test]
fn matched_labels_agrees_with_contains_and_the_unresolved_span_labels() {
    // All seven rule kinds plus a namespace preset, so the invariant is
    // stated over every rule shape the engine has.
    let mut preset = rule(
        "preset",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("secret:default").expect("a preset"),
        },
    );
    preset.label = Some("credentials".to_owned());
    let mut exact = kv_rule("kv", &["password"]);
    exact.label = Some("credentials".to_owned());
    let redactor = compile(vec![
        prefix("prefix", &["sk-"], 4),
        exact,
        preset,
        rule("segment", literal_segments(&["/etc/passwd"])),
        context(
            "context",
            &["dob"],
            vec![run(custom("0123456789/"), 10, Some(10))],
        ),
        literals("literals", &["alpha-secret"]),
        url_rule("url", &["https"], &[]),
    ]);
    let samples = [
        ("", Vec::new()),
        ("nothing sensitive at all", Vec::new()),
        ("sk-abc12345", vec!["prefix"]),
        ("password=hunter2", vec!["credentials"]),
        ("token AKIAABCDEFGHIJKLMNOP", vec!["credentials"]),
        ("see /etc/passwd", vec!["segment"]),
        ("dob 02/29/2024", vec!["context"]),
        ("alpha-secret", vec!["literals"]),
        ("https://example.com", vec!["url"]),
        (
            "sk-abc12345 password=hunter2 /etc/passwd alpha-secret",
            vec!["credentials", "literals", "prefix", "segment"],
        ),
    ];
    for (text, expected) in samples {
        let labels = redactor.matched_labels(text).expect("runs");
        assert_eq!(labels, expected, "{text:?}");
        assert_eq!(
            labels.is_empty(),
            !redactor.contains(text).expect("runs"),
            "{text:?}: matched_labels and contains disagree"
        );
        assert_eq!(labels, unresolved_span_labels(&redactor, text), "{text:?}");
    }
}

#[test]
fn matched_labels_reports_a_rule_the_resolved_report_hides() {
    // Resolved mode keeps one winner of an overlap; the classification is
    // the unresolved scan, so both rules that matched are named.
    let redactor = compile(vec![
        labelled("outer", "outer-kind", &["abcdefghij"]),
        labelled("inner", "inner-kind", &["fghijklmno"]),
    ]);
    let text = "abcdefghijklmno";
    assert_eq!(
        redactor.matched_labels(text).expect("runs"),
        vec!["inner-kind", "outer-kind"]
    );
    assert_eq!(
        redactor.find_spans(text, true).expect("runs").len(),
        1,
        "the resolved report keeps one span"
    );
}

#[test]
fn matched_labels_refuses_an_oversized_input_whatever_the_policy() {
    // Under the redact policy `contains` answers `true`; a classification
    // that never examined the text must not look clean, so it refuses.
    let redactor = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "[overflow]");
    assert!(redactor.contains("sk-abc12345").expect("policy answers"));
    let error = redactor
        .matched_labels("sk-abc12345")
        .expect_err("a classification refuses");
    assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
}

#[test]
fn matched_labels_never_consults_the_span_budget() {
    // Classification emits no span list, so `max_spans` cannot bound the
    // scan: a zero budget still classifies every firing rule.
    let redactor = CompiledRedactor::compile(
        vec![prefix("sk", &["sk-"], 4), prefix("pk", &["pk-"], 4)],
        None,
        Some(0),
    )
    .expect("compiles");
    let text = "sk-abc12345 and pk-def67890";
    assert!(
        redactor.scrub(text).is_err(),
        "the span budget still bounds a scrub"
    );
    assert_eq!(
        redactor.matched_labels(text).expect("runs"),
        vec!["pk", "sk"]
    );
}

#[test]
fn fire_order_runs_earlier_stages_first_for_out_of_stage_order_rules() {
    let mut late_first = labelled("late_a", "stage1", &["LATE-A"]);
    late_first.stage = 1;
    let mut late_second = labelled("late_b", "stage1_b", &["LATE-B"]);
    late_second.stage = 1;
    let mut early = labelled("early", "stage0", &["EARLY"]);
    early.stage = 0;

    let redactor = compile(vec![late_first, late_second, early]);
    assert_eq!(
        redactor.fire_order,
        vec![2, 0, 1],
        "fire_order places stage 0 before stage 1 while preserving declaration order within a stage"
    );

    assert!(redactor.contains("EARLY").expect("runs"));
    assert!(redactor.contains("LATE-A").expect("runs"));
    assert!(!redactor.contains("nothing").expect("runs"));
    assert_eq!(
        redactor
            .matched_labels("LATE-B EARLY LATE-A")
            .expect("runs"),
        vec!["stage0", "stage1", "stage1_b"]
    );
    assert_eq!(
        redactor
            .matched_labels_folded(
                "EA\u{200b}RLY LATE-A",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect("runs"),
        vec!["stage0", "stage1"]
    );
}

#[test]
fn matched_labels_folded_classifies_both_lanes() {
    let redactor = compile(vec![
        prefix("cennan", &["w-"], 32),
        rule("token", literal_segments(&["raw-token"])),
    ]);
    let evasion = format!("w-\u{200b}{}", "a".repeat(32));
    let mode = fold_impl::Mode::AsciiPrintable;
    assert!(
        redactor.matched_labels(&evasion).expect("runs").is_empty(),
        "the raw bytes do not match the grammar"
    );
    assert_eq!(
        redactor
            .matched_labels_folded(&evasion, mode, false, None)
            .expect("runs"),
        vec!["cennan"]
    );
    let mixed = format!("raw-token {evasion}");
    assert_eq!(
        redactor
            .matched_labels_folded(&mixed, mode, false, None)
            .expect("runs"),
        vec!["cennan", "token"]
    );
    for text in [evasion.as_str(), mixed.as_str(), "nothing", ""] {
        let labels = redactor
            .matched_labels_folded(text, mode, false, None)
            .expect("runs");
        assert_eq!(
            labels.is_empty(),
            !redactor
                .contains_folded(text, mode, false, None)
                .expect("runs"),
            "{text:?}: matched_labels_folded and contains_folded disagree"
        );
        let mut expected: Vec<String> = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs")
            .into_iter()
            .map(|span| span.label)
            .collect();
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(labels, expected, "{text:?}");
    }
}

#[test]
fn matched_labels_folded_projects_an_allowlist_onto_the_original() {
    // The allowlist reads the candidate mapped back to the original text,
    // so an exempt raw value stays exempt even where the fold hides the
    // lookalike: the offset request is what keeps the two lanes from
    // classifying the same text differently.
    let mut exempt = prefix("sk", &["sk-"], 4);
    exempt.allow_exact = vec!["sk-demo".to_owned()];
    let redactor = compile(vec![exempt]);
    let mode = fold_impl::Mode::AsciiPrintable;
    assert!(
        redactor
            .matched_labels_folded("sk-demo", mode, false, None)
            .expect("runs")
            .is_empty()
    );
    assert_eq!(
        redactor
            .matched_labels_folded("sk-\u{200b}demo", mode, false, None)
            .expect("runs"),
        vec!["sk"]
    );
}

#[test]
fn matched_labels_covers_the_full_rule_budget() {
    // 256 rules with 256 distinct labels is `MAX_RULES`: the last label id
    // is 255, the top bit of the 32-byte set, so this pins the bitset's
    // boundary and the `u8` id without a 257th rule to reach it.
    let specs: Vec<RuleSpec> = (0..MAX_RULES)
        .map(|index| {
            let mut spec = rule(
                &format!("r{index:03}"),
                literal_segments(&[&format!("secret{index:03}")]),
            );
            spec.label = Some(format!("kind{index:03}"));
            spec
        })
        .collect();
    let redactor = compile(specs);
    let text: Vec<String> = (0..MAX_RULES)
        .map(|index| format!("secret{index:03}"))
        .collect();
    let text = text.join(" ");
    let expected: Vec<String> = (0..MAX_RULES)
        .map(|index| format!("kind{index:03}"))
        .collect();
    assert_eq!(redactor.matched_labels(&text).expect("runs"), expected);
    assert_eq!(unresolved_span_labels(&redactor, &text), expected);
}

#[test]
fn matched_labels_folded_treats_a_masked_position_as_non_printable() {
    // The Python boundary neutralizes a lone surrogate to U+FFFD and marks
    // its character position. That scalar is printable, so only the mask
    // rejoins the literal it was splitting; without it the classification
    // would disagree with the fire predicate on the same argument.
    let redactor = compile(vec![literals("known", &["AKIAIOSFODNN7EXAMPLE"])]);
    let text = "AKIA\u{fffd}IOSFODNN7EXAMPLE";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
    assert!(
        redactor
            .matched_labels_folded(text, mode, false, None)
            .expect("runs")
            .is_empty(),
        "the neutralized scalar is printable, so the raw fold keeps it"
    );
    assert_eq!(
        redactor
            .matched_labels_folded_masked(text, mode, false, None, &[4])
            .expect("runs"),
        vec!["known"]
    );
    assert!(
        redactor
            .contains_folded_masked(text, mode, false, None, &[4])
            .expect("runs"),
        "the mask is what makes the classification agree with the fire predicate"
    );
}

#[test]
fn matched_labels_folded_enforces_the_fold_arguments() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    // A bad `fold_fullstop` is a refusal, never a limit overflow.
    let refused = redactor
        .matched_labels_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("an impossible fold_fullstop refuses");
    assert!(!refused.is_limit_exceeded());
    // `max_chars` is fail-closed whatever the policy.
    let policy = redacting(vec![prefix("sk", &["sk-"], 4)], 64, "[overflow]");
    let error = policy
        .matched_labels_folded(
            "sk-abc12345",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(4),
        )
        .expect_err("over the fold budget");
    assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
}

#[test]
fn scrub_report_spans_match_resolved_find_spans() {
    let mut stage0 = rule("stage0", literal_segments(&["BETA"]));
    stage0.stage = 0;
    stage0.replace = Some(Replace::Literal("<S0>".to_owned()));
    let mut stage1_early = rule("stage1_early", literal_segments(&["ALPHA"]));
    stage1_early.stage = 1;
    stage1_early.replace = Some(Replace::Literal("<S1>".to_owned()));
    let mut stage1_overlap = rule("stage1_overlap", literal_segments(&["<S0>!"]));
    stage1_overlap.stage = 1;
    stage1_overlap.replace = Some(Replace::Literal("<BOTH>".to_owned()));
    let redactor = compile(vec![stage0, stage1_early, stage1_overlap]);

    // Stage 1 matches before stage 0: collected out of start order while
    // counts keep pipeline first-fire order.
    let out_of_order = "ALPHA BETA";
    let report = redactor.scrub_report(out_of_order).expect("runs");
    assert_eq!(
        report.spans,
        redactor.find_spans(out_of_order, true).expect("runs")
    );
    assert_eq!(
        report.counts,
        vec![("stage0".to_owned(), 1), ("stage1_early".to_owned(), 1)]
    );
    assert_eq!(
        report
            .spans
            .iter()
            .map(|span| (span.start, span.end, span.rule.as_str()))
            .collect::<Vec<_>>(),
        vec![(0, 5, "stage1_early"), (6, 10, "stage0")]
    );

    // Equal-start cross-stage overlap and multibyte UTF-8 offsets.
    let cross_stage = "é 🔐 ALPHA BETA!";
    let report = redactor.scrub_report(cross_stage).expect("runs");
    assert_eq!(
        report.spans,
        redactor.find_spans(cross_stage, true).expect("runs")
    );
    assert_eq!(
        report
            .spans
            .iter()
            .map(|span| (span.start, span.end, span.rule.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (4, 9, "stage1_early"),
            (10, 14, "stage0"),
            (10, 15, "stage1_overlap"),
        ]
    );

    // Empty and no-match inputs.
    for clean in ["", "plain é 🔐 text"] {
        let report = redactor.scrub_report(clean).expect("runs");
        assert!(report.counts.is_empty());
        assert!(report.spans.is_empty());
        assert_eq!(
            report.spans,
            redactor.find_spans(clean, true).expect("runs")
        );
    }
}

#[test]
fn scrub_report_counts_merge_same_name_rules_in_first_fire_order() {
    // Two rules share a name: their hits merge into one count entry, kept
    // at the position where that name first fired, and each rule resolves
    // its slot once rather than scanning the counts per span.
    let redactor = compile(vec![
        rule("shared", literal_segments(&["aa"])),
        rule("other", literal_segments(&["bb"])),
        rule("shared", literal_segments(&["cc"])),
    ]);
    let report = redactor.scrub_report("cc bb aa aa").expect("runs");
    assert_eq!(
        report.counts,
        vec![("shared".to_owned(), 3), ("other".to_owned(), 1)]
    );
    // The scrubbed text is the same pass as `scrub`, and no rule fires on
    // a text it cannot match.
    assert_eq!(report.text, "*** *** *** ***");
    assert!(
        redactor
            .scrub_report("nothing")
            .expect("runs")
            .counts
            .is_empty()
    );
}

#[test]
fn max_spans_refuses_instead_of_truncating() {
    let spec = prefix("sk", &["sk-"], 4);
    let redactor = CompiledRedactor::compile(vec![spec], None, Some(1)).expect("compiles");
    let two = "sk-abc12345 and sk-def67890";
    let err = redactor.scrub(two).expect_err("second span refused");
    assert!(err.message().contains("max_spans"), "{}", err.message());
    assert_eq!(scrub(&redactor, "sk-abc12345"), "***");
}
