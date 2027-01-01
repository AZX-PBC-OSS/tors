use super::*;

// --- input limits and overflow policy ----------------------------------

#[test]
fn max_input_chars_counts_scalar_values_and_includes_the_exact_cap() {
    let redactor = capped(Vec::new(), 3);
    // Three scalars, whatever their UTF-8 widths.
    for text in ["", "abc", "ééé", "日本語", "a\u{1f600}b"] {
        assert_eq!(redactor.scrub(text).expect("within the cap"), text);
    }
    for text in [
        "abcd",
        "éééé",
        "日本語x",
        "a\u{1f600}bc",
        "\u{10000}\u{10000}\u{10000}\u{10000}",
    ] {
        let error = redactor.scrub(text).expect_err("over the cap");
        assert_eq!(
            error.kind(),
            RedactorErrorKind::InputLimitExceeded,
            "{text:?} is over a three-scalar cap"
        );
    }
    let zero = capped(Vec::new(), 0);
    assert_eq!(zero.scrub("").expect("empty fits"), "");
    assert_eq!(
        zero.scrub("a")
            .expect_err("one scalar over a zero cap")
            .kind(),
        RedactorErrorKind::InputLimitExceeded
    );
}

#[test]
fn every_scan_method_enforces_max_input_chars_even_on_a_rule_free_redactor() {
    let redactor = capped(Vec::new(), 3);
    let over = "abcd";
    let expect_limit = |error: RedactorError| {
        assert_eq!(
            error.kind(),
            RedactorErrorKind::InputLimitExceeded,
            "{}",
            error.message()
        );
    };
    expect_limit(redactor.scrub(over).expect_err("over the cap"));
    expect_limit(redactor.contains(over).expect_err("over the cap"));
    expect_limit(redactor.find_spans(over, true).expect_err("over the cap"));
    expect_limit(redactor.find_spans(over, false).expect_err("over the cap"));
    expect_limit(redactor.scrub_report(over).expect_err("over the cap"));
    expect_limit(
        redactor
            .scrub_folded(over, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .contains_folded(over, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .scrub_folded_masked(over, fold_impl::Mode::AsciiPrintable, false, None, &[])
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .contains_folded_masked(over, fold_impl::Mode::AsciiPrintable, false, None, &[])
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .find_spans_folded(over, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .find_spans_folded(over, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect_err("over the cap"),
    );
    // The cap is a bound, not a rewrite: the identity holds at the cap.
    assert_eq!(redactor.scrub("abc").expect("within the cap"), "abc");
    assert!(!redactor.contains("abc").expect("within the cap"));
}

#[test]
fn input_span_and_char_budgets_count_as_limit_overflows() {
    let input = capped(Vec::new(), 1).scrub("ab").expect_err("over the cap");
    let spans = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(0))
        .expect("compiles")
        .scrub("sk-abc12345")
        .expect_err("over the span budget");
    let chars = compile(vec![prefix("sk", &["sk-"], 4)])
        .scrub_folded(
            "sk-abc12345",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(1),
        )
        .expect_err("over the char budget");
    for error in [input, spans, chars] {
        assert!(error.is_limit_exceeded(), "{error} is a limit overflow");
    }
    // A refusal is a bad argument, not bounded work: the public scan path
    // still surfaces it and the policy does not treat it as a limit.
    let refused = compile(vec![prefix("sk", &["sk-"], 4)])
        .scrub_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("an impossible fold_fullstop refuses");
    assert!(!refused.is_limit_exceeded());
    assert_eq!(
        RedactorErrorKind::InputLimitExceeded.as_str(),
        "input_limit_exceeded"
    );
}

#[test]
fn limit_policy_redact_answers_scrub_and_contains_fail_closed() {
    let over = "sk-abc12345";
    // The input cap is 3 scalars, so every scan of `over` overflows.
    let redactor = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "[overflow]");
    assert_eq!(redactor.scrub(over).expect("policy answers"), "[overflow]");
    assert!(redactor.contains(over).expect("policy answers"));
    let mode = fold_impl::Mode::AsciiPrintable;
    assert_eq!(
        redactor
            .scrub_folded(over, mode, false, None)
            .expect("policy answers"),
        "[overflow]"
    );
    assert!(
        redactor
            .contains_folded(over, mode, false, None)
            .expect("policy answers")
    );
    // A replacement equal to the input keeps the borrow contract intact.
    let echo = redacting(Vec::new(), 1, over);
    assert!(matches!(
        echo.scrub(over).expect("policy answers"),
        Cow::Borrowed(_)
    ));
    assert!(matches!(
        echo.scrub_folded(over, mode, false, None)
            .expect("policy answers"),
        Cow::Borrowed(_)
    ));
    // Within the cap the policy is invisible and the rule still redacts.
    let within = redacting(vec![prefix("sk", &["sk-"], 4)], 32, "[overflow]");
    assert_eq!(within.scrub(over).expect("within the cap"), "***");
    assert!(within.contains(over).expect("within the cap"));
}

#[test]
fn limit_policy_redact_still_refuses_span_reports() {
    let over = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "***");
    let text = "sk-abc12345";
    for error in [
        over.find_spans(text, true).expect_err("spans refuse"),
        over.find_spans(text, false).expect_err("spans refuse"),
        over.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect_err("spans refuse"),
        over.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect_err("spans refuse"),
        over.scrub_report(text).expect_err("reports refuse"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
    }
    // The span budget is a limit overflow too: `scrub` answers, the two
    // span reports still refuse a report they cannot complete.
    let budget = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        CompiledRedactorOptions {
            max_spans: Some(1),
            limit_policy: LimitPolicy::Redact("***".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("compiles");
    let two = "sk-abc12345 and sk-def67890";
    assert_eq!(budget.scrub(two).expect("policy answers"), "***");
    for error in [
        budget.find_spans(two, true).expect_err("spans refuse"),
        budget.find_spans(two, false).expect_err("spans refuse"),
        budget
            .find_spans_folded(two, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect_err("spans refuse"),
        budget
            .find_spans_folded(two, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect_err("spans refuse"),
        budget.scrub_report(two).expect_err("reports refuse"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
    }
    // The fold budget is the third limit overflow a report must never
    // turn into a successful fallback, including on a rule-free redactor.
    let char_budget = CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact("***".to_owned())),
    )
    .expect("compiles");
    for resolve_overlaps in [true, false] {
        let error = char_budget
            .find_spans_folded(
                "abc",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(1),
                resolve_overlaps,
            )
            .expect_err("char limit refuses");
        assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
    }
}

#[test]
fn limit_policy_redact_discards_partial_staged_output() {
    let mut first = prefix("first", &["aa-"], 4);
    first.replace = Some(Replace::Literal("<first>".to_owned()));
    let mut second = prefix("second", &["bb-"], 4);
    second.stage = 1;
    let redactor = CompiledRedactor::compile_with_options(
        vec![first, second],
        CompiledRedactorOptions {
            max_spans: Some(1),
            limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("compiles");
    let text = "aa-aaaa bb-bbbb";
    // Stage 0 has already replaced its match when stage 1 overflows the
    // cumulative span budget. Neither public body may leak that partial
    // output instead of the configured fail-closed answer.
    assert_eq!(redactor.scrub(text).expect("policy answers"), "[overflow]");
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("policy answers"),
        "[overflow]"
    );
}

#[test]
fn limit_policy_redact_answers_the_folded_limits() {
    let redactor = CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact("***".to_owned())),
    )
    .expect("compiles");
    let mode = fold_impl::Mode::AsciiPrintable;
    // The fold's own `max_chars` refusal is a limit overflow: the policy
    // answers it instead of the partial buffer or an error.
    assert_eq!(
        redactor
            .scrub_folded("abc", mode, false, Some(1))
            .expect("policy answers"),
        "***"
    );
    assert!(
        redactor
            .contains_folded("abc", mode, false, Some(1))
            .expect("policy answers")
    );
    // ... and so is a folded stage that exceeds `max_spans`.
    let budget = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        CompiledRedactorOptions {
            max_spans: Some(1),
            limit_policy: LimitPolicy::Redact("***".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("compiles");
    assert_eq!(
        budget
            .scrub_folded("sk-abc12345 sk-\u{200b}def67890", mode, false, None)
            .expect("policy answers"),
        "***"
    );
}

#[test]
fn fold_argument_refusals_win_over_the_input_limit() {
    let over = "sk-abc12345";
    let redactor = capped(vec![prefix("sk", &["sk-"], 4)], 3);
    // An incoherent `fold_fullstop` is a bad argument, never a limit
    // overflow, so it answers `Refused` before the input cap is read.
    let error = redactor
        .scrub_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("an impossible fold_fullstop refuses");
    assert_eq!(error.kind(), RedactorErrorKind::Refused);
    // ... and the input cap outranks the fold's char cap.
    let error = redactor
        .scrub_folded(over, fold_impl::Mode::AsciiPrintable, false, Some(1))
        .expect_err("the input cap wins");
    assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
    // The fail-closed policy swallows limit overflows only, so the fold
    // argument refusal still reaches the caller.
    let redacting_over = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "***");
    for error in [
        redacting_over
            .scrub_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("the refusal is not a limit overflow"),
        redacting_over
            .contains_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("the refusal is not a limit overflow"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
    }
    for resolve_overlaps in [true, false] {
        let error = redacting_over
            .find_spans_folded(
                over,
                fold_impl::Mode::AsciiPrintable,
                true,
                None,
                resolve_overlaps,
            )
            .expect_err("fold arguments precede the input cap");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
    }
}

#[test]
fn compile_with_options_charges_the_overflow_replacement_against_the_spec_budget() {
    let oversized = "x".repeat(MAX_SPEC_BYTES + 1);
    let error = CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact(oversized)),
    )
    .err()
    .expect("the replacement is spec bytes");
    assert_eq!(error.kind(), RedactorErrorKind::Refused);
    assert!(error.message().contains("budget"), "{}", error.message());

    // The inclusive budget covers the replacement AND the rules, not
    // merely each in isolation.
    let at_budget = "x".repeat(MAX_SPEC_BYTES);
    CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact(at_budget.clone())),
    )
    .expect("a replacement exactly at the budget compiles");
    let error = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        options(None, LimitPolicy::Redact(at_budget)),
    )
    .err()
    .expect("rule bytes share the replacement's budget");
    assert_eq!(error.kind(), RedactorErrorKind::Refused);

    let redactor = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        options(Some(64), LimitPolicy::Redact("***".to_owned())),
    )
    .expect("compiles");
    assert_eq!(redactor.max_input_chars(), Some(64));
    assert_eq!(redactor.overflow_replacement(), Some("***"));

    let throwing = compile(vec![prefix("sk", &["sk-"], 4)]);
    assert_eq!(throwing.max_input_chars(), None);
    assert_eq!(throwing.overflow_replacement(), None);
}
