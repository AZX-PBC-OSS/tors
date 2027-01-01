use super::*;

#[test]
fn owner_claims_map_through_changed_and_empty_windows() {
    let growing = [WindowEdit {
        start: 2,
        end: 4,
        rep_len: 3,
    }];
    assert_eq!(
        map_claims_through_windows(&[(0, 1), (3, 5), (6, 7)], &growing),
        vec![(0, 1), (2, 6), (7, 8)]
    );
    let mut unsorted = vec![(3, 5), (0, 1), (6, 7), (3, 4)];
    normalize_owner_claims_in_place(&mut unsorted);
    assert_eq!(unsorted, vec![(0, 1), (3, 5), (6, 7)]);

    let empty = [WindowEdit {
        start: 2,
        end: 4,
        rep_len: 0,
    }];
    assert_eq!(
        map_claims_through_windows(&[(3, 4), (5, 6)], &empty),
        vec![(3, 4)]
    );

    let multiple = [
        WindowEdit {
            start: 2,
            end: 4,
            rep_len: 3,
        },
        WindowEdit {
            start: 6,
            end: 8,
            rep_len: 0,
        },
    ];
    assert_eq!(
        map_claims_through_windows(&[(1, 9)], &multiple),
        vec![(1, 8)]
    );
}

// --- bounded max_rounds ------------------------------------------------

/// Two links of a chain that needs a second round: stage 1 turns `G` into
/// `XY` and stage 0 expands `XY`, so no single pass can see both.
fn two_link_cascade() -> Vec<RuleSpec> {
    vec![
        rewrite("grow", 1, "G", "XY"),
        rewrite("expand", 0, "XY", "abcdefghijkl"),
    ]
}

/// Three links, one per round: stage 2 turns `ccc` into `bbb`, stage 1
/// `bbb` into `aaa`, and stage 0 `aaa` into the final redaction.
fn three_link_cascade() -> Vec<RuleSpec> {
    vec![
        rewrite("third", 2, "ccc", "bbb"),
        rewrite("second", 1, "bbb", "aaa"),
        rewrite("first", 0, "aaa", "***"),
    ]
}

#[test]
fn max_rounds_is_validated_at_compile_time() {
    assert_eq!(MAX_ROUNDS, 32, "the documented round cap");
    for max_rounds in [0, MAX_ROUNDS + 1] {
        let error = CompiledRedactor::compile_with_options(Vec::new(), round_options(max_rounds))
            .err()
            .expect("out of range");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
        assert!(
            error.message().contains("max_rounds"),
            "{}",
            error.message()
        );
    }
    for max_rounds in [1, MAX_ROUNDS] {
        with_rounds(Vec::new(), max_rounds);
    }
}

#[test]
fn the_default_option_set_is_one_round() {
    // A derived `Default` would zero the field and refuse every ordinary
    // scan, so the default is pinned both as a value and as behaviour.
    assert_eq!(CompiledRedactorOptions::default().max_rounds, 1);
    let redactor = CompiledRedactor::compile_with_options(
        vec![rewrite("double", 0, "a", "aa")],
        CompiledRedactorOptions::default(),
    )
    .expect("the default options compile");
    assert_eq!(scrub(&redactor, "a"), "aa");
}

#[test]
fn one_round_runs_the_single_pass_only() {
    let redactor = with_rounds(two_link_cascade(), 1);
    assert_eq!(scrub(&redactor, "G"), "XY", "stage 1's own output stands");
    // The single-pass replacement every earlier release shipped.
    let double = with_rounds(vec![rewrite("double", 0, "a", "aa")], 1);
    assert_eq!(scrub(&double, "a"), "aa");
}

#[test]
fn a_second_round_converges_a_two_link_cascade() {
    let redactor = with_rounds(two_link_cascade(), 2);
    let text = "G";
    assert_eq!(scrub(&redactor, text), "abcdefghijkl");
    // The report comes out of the same pass as the redaction.
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.text, scrub(&redactor, text));
    assert_eq!(
        report.spans,
        redactor.find_spans(text, true).expect("converged")
    );
    assert_eq!(
        report.counts,
        vec![("grow".to_owned(), 1), ("expand".to_owned(), 1)]
    );
    // One edit per round, so two spans are charged and the confirmation
    // pass behind the spent budget charges nothing.
    let two_spans = CompiledRedactor::compile_with_options(
        two_link_cascade(),
        CompiledRedactorOptions {
            max_spans: Some(2),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    assert_eq!(scrub(&two_spans, text), "abcdefghijkl");
    let one_span = CompiledRedactor::compile_with_options(
        two_link_cascade(),
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let error = one_span.scrub(text).expect_err("two edits, one span");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
    // The folded pipeline converges to the same text and span geometry.
    let folded = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("converged");
    assert_eq!(folded, "abcdefghijkl");
    let folded_spans = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("converged");
    assert_eq!(geometry(&folded_spans), geometry(&report.spans));
}

#[test]
fn every_multi_round_refold_enforces_max_chars() {
    let redactor = with_rounds(two_link_cascade(), 2);
    // The input and round 0's `XY` fit. Only the converged round's
    // twelve-scalar output crosses the fold's independent cap.
    let error = redactor
        .scrub_folded("G", fold_impl::Mode::AsciiPrintable, false, Some(11))
        .expect_err("the final refold crosses max_chars");
    assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
}

#[test]
fn a_third_link_refuses_at_two_rounds() {
    let two = with_rounds(three_link_cascade(), 2);
    let error = two.scrub("ccc").expect_err("still changing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert!(
        error.message().contains("max_rounds"),
        "{}",
        error.message()
    );
    assert!(error.is_limit_exceeded(), "the round cap is a limit");
    // The same chain converges once the budget covers all three links.
    let three = with_rounds(three_link_cascade(), 3);
    assert_eq!(scrub(&three, "ccc"), "***");
}

#[test]
fn folded_only_growth_can_refuse_while_the_raw_lane_is_converged() {
    let redactor = with_rounds(vec![rewrite("double", 0, "ab", "abab")], 2);
    let text = "a\u{200b}b";

    assert_eq!(scrub(&redactor, text), text);
    let error = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the fold reveals a rule that keeps growing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
}

#[test]
fn cancelling_stage_edits_do_not_prove_a_fixed_point() {
    let specs = || {
        vec![
            rewrite("forward", 0, "a", "b"),
            rewrite("back", 1, "b", "a"),
        ]
    };
    // The single pass retains its old net output, but every stage still
    // changes bytes on every repeated round. Equal round-boundary text is
    // therefore not the zero-edit fixed point the round contract requires.
    assert_eq!(scrub(&with_rounds(specs(), 1), "a"), "a");
    let redactor = with_rounds(specs(), 2);
    let error = redactor.scrub("a").expect_err("the stages keep editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    let error = redactor
        .scrub_folded("a", fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the folded stages keep editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
}

#[test]
fn cancelling_edits_within_one_stage_do_not_prove_a_fixed_point() {
    let specs = || {
        vec![
            rewrite("drop", 0, "a", ""),
            rewrite("restore", 0, "b", "ab"),
        ]
    };
    // The two disjoint edits cancel in the stage's final bytes, but the
    // stage still changes bytes on every pass and must not converge.
    assert_eq!(scrub(&with_rounds(specs(), 1), "ab"), "ab");
    let redactor = with_rounds(specs(), 2);
    let error = redactor.scrub("ab").expect_err("the stage keeps editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    let error = redactor
        .scrub_folded("ab", fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the folded stage keeps editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
}

#[test]
fn a_multi_round_scan_does_not_bound_its_output_by_max_input_chars() {
    // `max_input_chars` admits input, never an intermediate or final
    // output: a 95-scalar input may converge to 106 scalars under a
    // 100-scalar cap.
    let text = format!("{}G{}", "a".repeat(50), "a".repeat(44));
    assert_eq!(text.chars().count(), 95);
    let specs = || {
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "abcdefghijkl"),
        ]
    };
    let capped = CompiledRedactor::compile_with_options(
        specs(),
        CompiledRedactorOptions {
            max_input_chars: Some(100),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let out = scrub(&capped, &text);
    assert_eq!(out.chars().count(), 106);
    let folded = capped
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("the folded output may outgrow the input cap");
    assert_eq!(folded.chars().count(), 106);
    // The cap still refuses an input past it.
    let over = "a".repeat(101);
    assert_eq!(
        capped.scrub(&over).expect_err("input past the cap").kind(),
        RedactorErrorKind::InputLimitExceeded
    );
    // And no cap at all is required for a multi-round scan.
    let uncapped = with_rounds(specs(), 2);
    assert_eq!(scrub(&uncapped, "G"), "abcdefghijkl");
}

#[test]
fn the_growth_ceiling_admits_the_bound_and_refuses_one_past_it() {
    // A 100-byte input with a 101-byte first round leaves `B` at its
    // 64 KiB floor, so each case differs only in the second round's
    // expansion.
    let text = format!("{}G{}", "a".repeat(50), "a".repeat(49));
    assert_eq!(text.len(), 100);
    let grow = |replacement: &str| {
        let specs = vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", replacement),
        ];
        CompiledRedactor::compile_with_options(specs, round_options(2)).expect("specs compile")
    };
    // Round 1 writes `L0 - 2 + K` bytes: 65535, 65536 (the ceiling), and
    // one past it.
    for (expansion, expected) in [(65_436usize, 65_535usize), (65_437, 65_536)] {
        let out = grow(&"z".repeat(expansion))
            .scrub(&text)
            .expect("inside the ceiling");
        assert_eq!(out.len(), expected);
    }
    let error = grow(&"z".repeat(65_438))
        .scrub(&text)
        .expect_err("one past the ceiling");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        error.message(),
        "max_rounds growth ceiling exceeded: 65536 bytes from a 100-byte input and a 101-byte first round (rule \"expand\" in stage 0)"
    );
}

#[test]
fn later_round_growth_is_checked_before_template_expansion() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(600)));
    let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XY"), expand], 2);

    assert_template_growth_refusal_before_render(&redactor, "G");
}

#[test]
fn diverged_raw_shadow_checks_growth_before_template_expansion() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(600)));
    let redactor = with_rounds(
        vec![
            prefix("tok", &["tok-"], 3),
            rewrite("plant_grow", 1, "P", "XY"),
            expand,
        ],
        2,
    );

    assert_template_growth_refusal_before_render(&redactor, "tok-123\tP");
}

#[test]
fn diverged_raw_shadow_attributes_tail_growth_refusal_to_growing_rule() {
    let expand_name = format!("expand_{}", "x".repeat(121));
    let mut expand = rewrite(&expand_name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(511)));
    let redactor = with_rounds(
        vec![
            prefix("tok", &["tok-"], 3),
            expand,
            rewrite("shrink", 0, "SSSS", "x"),
            rewrite("plant_grow", 1, "P", "XY"),
            rewrite("plant_shrink", 1, "Q", "SSSS"),
        ],
        2,
    );
    let text = format!("tok-123\tP Q {}", "a".repeat(200));

    let raw_err = redactor
        .scrub(&text)
        .expect_err("raw pipeline crosses the growth ceiling on the trailing slice");
    let folded_err = redactor
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("diverged raw shadow crosses the growth ceiling on the trailing slice");

    assert_eq!(raw_err.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(folded_err.kind(), RedactorErrorKind::RoundLimitExceeded);
    let expected_rule = format!("(rule {expand_name:?} in stage 0)");
    assert!(
        raw_err.message().contains(&expected_rule),
        "unexpected raw error: {}",
        raw_err.message()
    );
    assert_eq!(
        folded_err.message(),
        raw_err.message(),
        "diverged raw shadow must attribute trailing-slice growth refusal to the growing rule, matching scrub()"
    );
}

#[test]
fn confirmation_growth_is_checked_before_template_expansion() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "TRIGGER", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(600)));
    let redactor = with_rounds(
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("reveal", 1, "XY", "TRIGGER"),
            expand,
        ],
        2,
    );

    assert_template_growth_refusal_before_render(&redactor, "G");
}

#[test]
fn template_expansion_admits_the_exact_growth_ceiling() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(512)));
    let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XY"), expand], 2);

    TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.set(0));
    let out = redactor.scrub("G").expect("the exact ceiling fits");
    assert_eq!(out.len(), 65_536);
    assert_eq!(TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.get()), 65_536);
}

#[test]
fn capture_and_token_growth_checks_match_rendered_lengths() {
    let cases = [
        (Replace::MaskCapture("m".repeat(15)), true),
        (Replace::MaskCapture("m".repeat(16)), false),
        (Replace::Token(Some("t".repeat(4))), true),
        (Replace::Token(Some("t".repeat(5))), false),
    ];
    // N = 10,000 bytes and L0 = 45,000 bytes, so B = 90,000.
    // Each exact replacement is 17 bytes plus the preserved separator.
    let text = "G ".repeat(5_000);
    for (replace, fits) in cases {
        let mut capture = prefix("capture", &["XY"], 6);
        capture.replace = Some(replace);
        let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XYabcdef"), capture], 2);
        let result = redactor.scrub(&text);
        if fits {
            assert_eq!(
                result.expect("the exact ceiling fits").len(),
                90_000,
                "the rendered length and the precomputed length agree"
            );
        } else {
            assert_eq!(
                result.expect_err("one byte past the ceiling").kind(),
                RedactorErrorKind::RoundLimitExceeded
            );
        }
    }
}

#[test]
fn span_budget_refuses_before_a_growth_capped_later_round_splice() {
    let text = format!("{}G{}", "a".repeat(50), "a".repeat(49));
    let redactor = CompiledRedactor::compile_with_options(
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "z".repeat(65_438).as_str()),
        ],
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    // Round 0 spends the only span. The next changing edit must refuse
    // that budget before its splice attempts an expansion past the
    // ceiling, rather than rendering the whole stage before checking.
    let error = redactor
        .scrub(&text)
        .expect_err("the second span is refused");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
}

#[test]
fn the_growth_ceiling_refuses_a_bound_its_arithmetic_cannot_hold() {
    for (input_bytes, round0_bytes) in [(usize::MAX, 0), (1, usize::MAX / 2 + 1)] {
        let error = GrowthCeiling::new(input_bytes, round0_bytes)
            .err()
            .expect("a ceiling this arithmetic cannot represent");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert!(
            error.message().contains("overflowed"),
            "{}",
            error.message()
        );
    }
    // The exact boundary the checks allow.
    assert!(GrowthCeiling::new(usize::MAX / 8, usize::MAX / 2).is_ok());
}

#[test]
fn a_self_idempotent_kv_rule_is_not_recharged_after_the_first_round() {
    // `password=<value>` renders `password=***`, so round 1 re-fires the
    // same rule on its own output and reproduces those bytes. That second
    // match must charge nothing: one span is the whole budget.
    let redactor = CompiledRedactor::compile_with_options(
        vec![kv_rule("kv", &["password"])],
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let text = "password=hunter2";
    assert_eq!(scrub(&redactor, text), "password=***");
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.text, "password=***");
    assert_eq!(report.counts, vec![("kv".to_owned(), 1)]);
    assert_eq!(geometry(&report.spans), vec![(0, 16)]);
    assert_eq!(
        report.spans,
        redactor.find_spans(text, true).expect("converged")
    );
    // A round 0 that changes no bytes keeps the borrow.
    assert!(matches!(
        redactor.scrub("password=***").expect("converged"),
        Cow::Borrowed(_)
    ));
}

#[test]
fn no_op_edits_preserve_origin_coordinates_for_later_changes() {
    // Round 1 resolves the self-idempotent KV match beside a real edit in
    // the same stage. Only the real edit may be recorded, and the map must
    // carry the no-op region without shifting either span back to the `G`.
    let redactor = CompiledRedactor::compile_with_options(
        vec![
            kv_rule("kv", &["password"]),
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "z"),
        ],
        CompiledRedactorOptions {
            max_spans: Some(3),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let text = "password=hunter2 G";
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.text, "password=*** z");
    assert_eq!(
        report.counts,
        vec![
            ("kv".to_owned(), 1),
            ("grow".to_owned(), 1),
            ("expand".to_owned(), 1),
        ]
    );
    assert_eq!(geometry(&report.spans), vec![(0, 16), (17, 18), (17, 18)]);
    assert_eq!(
        report.spans,
        redactor.find_spans(text, true).expect("converged")
    );
    assert_eq!(
        report.spans,
        redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("converged")
    );
}

#[test]
fn a_self_idempotent_userinfo_rule_is_not_recharged_after_the_first_round() {
    let redactor = CompiledRedactor::compile_with_options(
        vec![rule(
            "userinfo",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Log(LogRule::UriUserinfo),
            },
        )],
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let text = "https://u:hunter2@h";
    assert_eq!(scrub(&redactor, text), "https://u:***@h");
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.counts, vec![("userinfo".to_owned(), 1)]);
    assert_eq!(geometry(&report.spans), vec![(10, 17)]);
}

#[test]
fn a_no_op_round_keeps_the_carried_printability_mask() {
    // Stage 1 removes the `ZZ` that blocks the card's digit run, and stage
    // 0 reveals the card behind a neutralized lone surrogate only once the
    // blocking bytes are gone. The mask therefore has to survive round 0's
    // splices, including the self-idempotent kv match the round repeats.
    let card = || {
        let mut spec = rule(
            "reveal",
            RuleSpecKind::Prefix {
                prefixes: vec!["ak-".to_owned()],
                min_tail: 16,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Digits,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        spec.replace = Some(Replace::Literal("[card]".to_owned()));
        spec
    };
    let specs = || {
        vec![
            kv_rule("kv", &["password"]),
            card(),
            rewrite("unblock", 1, "ZZ", ""),
        ]
    };
    let text = "password=hunter2 ak-ZZ\u{fffd}4111111111111111";
    let masked_position = text
        .chars()
        .position(|scalar| scalar == '\u{fffd}')
        .expect("the fixture carries the surrogate");
    let redactor = with_rounds(specs(), 2);
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position])
            .expect("converged"),
        "password=*** [card]"
    );
    // Without a carried mask the printable replacement scalar breaks the
    // digit run, so the extra round cannot reveal the card.
    assert_eq!(
        redactor
            .scrub_folded(text, RENDERLESS, false, None)
            .expect("converged"),
        "password=*** ak-\u{fffd}4111111111111111"
    );
    // One round cannot reach the card at all, mask or not.
    let single = with_rounds(specs(), 1);
    assert_eq!(
        single
            .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position])
            .expect("single pass"),
        "password=*** ak-4111111111111111"
    );
}

/// Both round refusals (a text still changing after `max_rounds`, and a
/// splice that would pass the growth ceiling) must reach every method the
/// same way: the two scrubs answer the policy, the reports always refuse.
fn assert_round_limit_routing(specs: impl Fn() -> Vec<RuleSpec>, text: &str) {
    let throwing = with_rounds(specs(), 2);
    let redacting = CompiledRedactor::compile_with_options(
        specs(),
        CompiledRedactorOptions {
            limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let mode = fold_impl::Mode::AsciiPrintable;
    assert_eq!(
        throwing.scrub(text).expect_err("refuses").kind(),
        RedactorErrorKind::RoundLimitExceeded
    );
    assert_eq!(
        throwing
            .scrub_folded(text, mode, false, None)
            .expect_err("refuses")
            .kind(),
        RedactorErrorKind::RoundLimitExceeded
    );
    // The policy answers the two scrubs fail-closed.
    assert_eq!(redacting.scrub(text).expect("policy answers"), "[overflow]");
    assert_eq!(
        redacting
            .scrub_folded(text, mode, false, None)
            .expect("policy answers"),
        "[overflow]"
    );
    // A report or a resolved span list can never be answered fail-closed.
    for error in [
        throwing.scrub_report(text).expect_err("reports refuse"),
        throwing.find_spans(text, true).expect_err("spans refuse"),
        throwing
            .find_spans_folded(text, mode, false, None, true)
            .expect_err("spans refuse"),
        redacting.scrub_report(text).expect_err("reports refuse"),
        redacting.find_spans(text, true).expect_err("spans refuse"),
        redacting
            .find_spans_folded(text, mode, false, None, true)
            .expect_err("spans refuse"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    }
}

#[test]
fn round_limits_route_through_the_limit_policy() {
    // One refusal from the round budget, one from the growth ceiling.
    assert_round_limit_routing(|| vec![rewrite("double", 0, "a", "aa")], "a");
    let growth = format!("{}G{}", "a".repeat(50), "a".repeat(49));
    assert_round_limit_routing(
        || {
            vec![
                rewrite("grow", 1, "G", "XY"),
                rewrite("expand", 0, "XY", "z".repeat(65_438).as_str()),
            ]
        },
        &growth,
    );
}

#[test]
fn round_limit_message_names_rule_and_stage_without_leaking_input() {
    let secret = "sk-live-SUPERSECRET987654";
    // Equal-length ping-pong across stages 1 and 2: stage 1 fires first in
    // the confirmation pass and never echoes the matched secret bytes.
    let mut forward = rule(
        "token_forward",
        RuleSpecKind::Literals {
            literals: vec![secret.to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    forward.stage = 1;
    forward.replace = Some(Replace::Literal("sk-live-ALTSECRET00000000".to_owned()));
    let mut back = rule(
        "token_back",
        RuleSpecKind::Literals {
            literals: vec!["sk-live-ALTSECRET00000000".to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    back.stage = 2;
    back.replace = Some(Replace::Literal(secret.to_owned()));
    let raw_redactor = with_rounds(vec![forward, back], 2);

    let raw_error = raw_redactor.scrub(secret).expect_err("raw refuses");
    assert_eq!(raw_error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        raw_error.message(),
        "max_rounds exceeded: still changing after 2 rounds (rule \"token_forward\" in stage 1)"
    );
    assert!(
        !raw_error.message().contains("SUPERSECRET") && !raw_error.message().contains("ALTSECRET"),
        "round-limit message must never echo matched bytes: {}",
        raw_error.message()
    );

    // Non-ASCII folded ping-pong so `mutated_fold` is `Some` on every round
    // and on the confirmation pass: only the folded lane can match
    // `folded_secret`.
    let folded_secret = "sk-live-\u{200b}SUPERSECRET987654";
    let folded_alt = "sk-live-ALTSECRET00000000000";
    assert_eq!(folded_secret.len(), folded_alt.len());
    let mut folded_forward = rule(
        "token_forward",
        RuleSpecKind::Literals {
            literals: vec![secret.to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    folded_forward.stage = 1;
    folded_forward.replace = Some(Replace::Literal(folded_alt.to_owned()));
    let mut folded_back = rule(
        "token_back",
        RuleSpecKind::Literals {
            literals: vec![folded_alt.to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    folded_back.stage = 2;
    folded_back.replace = Some(Replace::Literal(folded_secret.to_owned()));
    let folded_redactor = with_rounds(vec![folded_forward, folded_back], 2);
    let folded_error = folded_redactor
        .scrub_folded(folded_secret, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("folded refuses");
    assert_eq!(folded_error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        folded_error.message(),
        "max_rounds exceeded: still changing after 2 rounds (rule \"token_forward\" in stage 1)"
    );
    assert!(
        !folded_error.message().contains("SUPERSECRET")
            && !folded_error.message().contains("ALTSECRET"),
        "round-limit message must never echo matched bytes: {}",
        folded_error.message()
    );

    // Length-changing confirmation failure also names the offending rule
    // and stage without including matched input bytes.
    let grow = rewrite("grow_loop", 2, "SECRET", "SECRETSECRET");
    let growing = with_rounds(vec![grow], 2);
    let error = growing.scrub(secret).expect_err("length-changing refuses");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        error.message(),
        "max_rounds exceeded: still changing after 2 rounds (rule \"grow_loop\" in stage 2)"
    );
    assert!(
        !error.message().contains("SECRET") && !error.message().contains("sk-live"),
        "round-limit message must never echo matched bytes: {}",
        error.message()
    );

    // Growth-ceiling refusals also name the offending rule and stage
    // without echoing matched secret bytes, on both raw and folded lanes.
    let growth_redactor = with_rounds(
        vec![
            rewrite("seed_stage", 2, secret, "TRIGGER"),
            rewrite("burst_expand", 1, "TRIGGER", &"Z".repeat(35_000)),
        ],
        2,
    );
    let growth_raw = format!("{secret} {secret}");
    let growth_folded = format!("{folded_secret} {folded_secret}");
    for growth_error in [
        growth_redactor
            .scrub(&growth_raw)
            .expect_err("raw growth refuses"),
        growth_redactor
            .scrub_folded(&growth_folded, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("folded growth refuses"),
    ] {
        assert_eq!(growth_error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert!(
            growth_error
                .message()
                .ends_with("(rule \"burst_expand\" in stage 1)"),
            "growth-ceiling message must name rule and stage: {}",
            growth_error.message()
        );
        assert!(
            !growth_error.message().contains("SUPERSECRET")
                && !growth_error.message().contains("TRIGGER")
                && !growth_error.message().contains("sk-live"),
            "growth-ceiling message must never echo matched bytes: {}",
            growth_error.message()
        );
    }
}

#[test]
fn single_input_methods_stay_on_original_coordinates_across_rounds() {
    let redactor = with_rounds(two_link_cascade(), 2);
    let mode = fold_impl::Mode::AsciiPrintable;
    // `expand` fires only on round 1's `XY`. None of these methods may
    // classify or report that later-round match on the original `G`.
    assert!(redactor.contains("G").expect("single input"));
    assert!(
        redactor
            .contains_folded("G", mode, false, None)
            .expect("single input")
    );
    assert_eq!(
        redactor.matched_labels("G").expect("single input"),
        vec!["grow"]
    );
    assert_eq!(
        redactor
            .matched_labels_folded("G", mode, false, None)
            .expect("single input"),
        vec!["grow"]
    );
    let unresolved = redactor.find_spans("G", false).expect("single input");
    assert_eq!(geometry(&unresolved), vec![(0, 1)]);
    assert_eq!(unresolved[0].rule, "grow");
    let folded = redactor
        .find_spans_folded("G", mode, false, None, false)
        .expect("single input");
    assert_eq!(geometry(&folded), vec![(0, 1)]);
    assert_eq!(folded[0].rule, "grow");
}
