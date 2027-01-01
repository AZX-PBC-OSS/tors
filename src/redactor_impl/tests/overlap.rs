use super::*;

// --- same-value overlap resolution -------------------------------------

/// A `context` rule matching the JSON array value of `set-cookie` or
/// `x-api-key`. `peel` adds the trailing delimiter run (`non_ws_delim`)
/// that lets the lower-priority recognizer consume the closing brace.
fn json_array_context(name: &str, priority: i16, peel: bool) -> RuleSpec {
    let mut segments = vec![
        Seg::Literal {
            value: " [\"".to_owned(),
            case_insensitive: false,
            capture: false,
        },
        Seg::Repeat {
            item: Box::new(Seg::Run {
                charset: custom(
                    "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=;/ _.-",
                ),
                min: 1,
                max: None,
                maximal: true,
                capture: false,
            }),
            min: 1,
            max: 16,
            sep: Some("\", \"".to_owned()),
            capture: false,
        },
        Seg::Literal {
            value: "\"]".to_owned(),
            case_insensitive: false,
            capture: false,
        },
    ];
    if peel {
        segments.push(Seg::Run {
            charset: Charset::NonWsDelim,
            min: 1,
            max: Some(1),
            maximal: true,
            capture: false,
        });
    }
    let mut spec = rule(
        name,
        RuleSpecKind::Context {
            phrases: vec!["set-cookie\"".to_owned(), "x-api-key\"".to_owned()],
            value_segments: segments,
            sep_chars: ":".to_owned(),
            max_sep_bytes: 1,
            case_insensitive: true,
            left: Boundary::Word,
            right: Boundary::Word,
            target: RedactTarget::Value,
        },
    );
    spec.priority = priority;
    spec.replace = Some(Replace::Literal(" \"***\"".to_owned()));
    spec
}

#[test]
fn same_value_context_alternatives_preserve_json_frames() {
    let text = r#"{"set-cookie": ["session=abc; Path=/"]}"#;
    let nested = r#"{"headers": {"x-api-key": ["k1", "k2"]}, "status": 200}"#;
    let specs = || {
        vec![
            json_array_context("full_array", 4, false),
            json_array_context("prefix_peel", 3, true),
        ]
    };
    let redactor = compile(specs());
    assert_eq!(scrub(&redactor, text), r#"{"set-cookie": "***"}"#);
    assert_eq!(
        scrub(&redactor, nested),
        r#"{"headers": {"x-api-key": "***"}, "status": 200}"#
    );

    let report = redactor.scrub_report(text).expect("scan runs");
    assert_eq!(report.text, r#"{"set-cookie": "***"}"#);
    assert_eq!(geometry(&report.spans), vec![(2, 38)]);
    assert_eq!(report.spans[0].rule, "full_array");
    assert_eq!(report.counts, vec![("full_array".to_owned(), 1)]);
    assert_eq!(
        geometry(&redactor.find_spans(nested, true).expect("scan runs")),
        vec![(14, 38)]
    );
    for name in fold_impl::MODE_NAMES {
        let mode = fold_impl::Mode::from_name(name).expect("a listed mode parses");
        let fullstop = mode.folds_fullstop();
        assert_eq!(
            redactor
                .scrub_folded(text, mode, fullstop, None)
                .expect("folded scan runs"),
            r#"{"set-cookie": "***"}"#,
            "folded parity in {name}"
        );
        assert_eq!(
            redactor
                .scrub_folded(nested, mode, fullstop, None)
                .expect("folded scan runs"),
            r#"{"headers": {"x-api-key": "***"}, "status": 200}"#,
            "nested folded parity in {name}"
        );
    }

    let unresolved = redactor.find_spans(text, false).expect("scan runs");
    let unresolved_nested = redactor.find_spans(nested, false).expect("scan runs");
    assert_eq!(geometry(&unresolved_nested), vec![(14, 38), (14, 39)]);
    assert_eq!(geometry(&unresolved), vec![(2, 38), (2, 39)]);
    assert_eq!(
        unresolved
            .iter()
            .map(|span| span.rule.as_str())
            .collect::<Vec<_>>(),
        vec!["full_array", "prefix_peel"]
    );
    assert!(redactor.contains(text).expect("scan runs"));
    assert_eq!(
        redactor.matched_labels(text).expect("scan runs"),
        vec!["full_array", "prefix_peel"]
    );

    // One changing round converges and the output is a borrowed fixed
    // point on rescan.
    let two =
        CompiledRedactor::compile_with_options(specs(), round_options(2)).expect("specs compile");
    assert_eq!(scrub(&two, text), r#"{"set-cookie": "***"}"#);
    assert!(matches!(
        two.scrub(r#"{"set-cookie": "***"}"#).expect("scan runs"),
        Cow::Borrowed(fixed) if fixed == r#"{"set-cookie": "***"}"#
    ));

    // One resolved span fits a one-span budget; the two unresolved
    // survivors need two.
    let one_span = CompiledRedactor::compile(specs(), None, Some(1)).expect("compiles");
    assert_eq!(scrub(&one_span, text), r#"{"set-cookie": "***"}"#);
    assert_eq!(
        one_span
            .find_spans(text, false)
            .expect_err("two unresolved survivors exceed one span")
            .kind(),
        RedactorErrorKind::SpanLimitExceeded
    );
    let two_spans = CompiledRedactor::compile(specs(), None, Some(2)).expect("compiles");
    assert_eq!(
        geometry(&two_spans.find_spans(text, false).expect("two fit")),
        vec![(2, 38), (2, 39)]
    );
}

/// A `kv` rule with the key-matching and replacement options the
/// same-value overlap tests vary.
fn kv_spec(
    name: &str,
    keys: &[&str],
    key_match: KeyMatch,
    quote_modes: Vec<QuoteMode>,
    priority: i16,
    preserve_key: bool,
) -> RuleSpec {
    let mut spec = rule(
        name,
        RuleSpecKind::Kv {
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            key_match,
            separators: "._-".to_owned(),
            anchors: Vec::new(),
            allow_spaces: false,
            quote_modes,
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key,
        },
    );
    spec.priority = priority;
    spec
}

#[test]
fn same_value_context_alternatives_fold_and_preserve_nested_phrases() {
    let specs = || {
        vec![
            json_array_context("full_array", 4, false),
            json_array_context("prefix_peel", 3, true),
        ]
    };

    // A leading invisible scalar is dropped by the fold; the folded and
    // raw candidates map back to the same value start and still resolve
    // as same-value alternatives.
    let leading = "{\"\u{200b}set-cookie\": [\"session=abc; Path=/\"]}";
    let redactor = compile(specs());
    assert_eq!(
        scrub(&redactor, leading),
        "{\"\u{200b}set-cookie\": \"***\"}"
    );
    assert_eq!(
        redactor
            .scrub_folded(leading, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs"),
        "{\"\u{200b}set-cookie\": \"***\"}"
    );
    assert!(
        redactor
            .contains_folded(leading, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs")
    );
    let folded_spans = redactor
        .find_spans_folded(leading, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("folded scan runs");
    assert_eq!(folded_spans.len(), 1);
    assert_eq!(folded_spans[0].rule, "full_array");
    assert_eq!(
        redactor.matched_labels(leading).expect("scan runs"),
        vec!["full_array", "prefix_peel"]
    );

    // An unrelated trailing invisible keeps the fold mutated while both
    // lanes produce the same JSON span.
    let trailing = "{\"set-cookie\": [\"session=abc; Path=/\"]}\u{200b}";
    assert_eq!(
        redactor
            .scrub_folded(trailing, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs"),
        "{\"set-cookie\": \"***\"}\u{200b}"
    );

    // A fold-revealed fullwidth trigger and brackets map the redaction
    // back over the original scalars and preserve the frame.
    #[cfg(feature = "fold")]
    {
        let fullwidth = "{\"\u{ff53}et-cookie\": \u{ff3b}\"session=abc; Path=/\"\u{ff3d}}";
        assert_eq!(
            redactor
                .scrub_folded(fullwidth, fold_impl::Mode::NfkcInvisible, true, None)
                .expect("folded scan runs"),
            "{\"\u{ff53}et-cookie\": \"***\"}"
        );
    }

    // Nested trigger phrases share the same value start. The winner's own
    // match geometry decides the span start, and a preceding span stays
    // disjoint.
    let nested_rule = |name: &str, phrase: &str, priority: i16| {
        let mut spec = json_array_context(name, priority, false);
        if let RuleSpecKind::Context { phrases, .. } = &mut spec.kind {
            *phrases = vec![phrase.to_owned()];
        }
        spec
    };
    let text = "{\"set-cookie\": [\"session=abc; Path=/\"]}";
    for (cookie_priority, set_cookie_priority, expected_start) in [(10, 0, 6usize), (0, 10, 2usize)]
    {
        let redactor = compile(vec![
            nested_rule("short", "cookie\"", cookie_priority),
            nested_rule("long", "set-cookie\"", set_cookie_priority),
            {
                let mut prefix = rule("open", literal_segments(&["{\""]));
                prefix.priority = 20;
                prefix.replace = Some(Replace::Literal("<<".to_owned()));
                prefix
            },
        ]);
        let report = redactor.scrub_report(text).expect("scan runs");
        assert_eq!(report.text, "<<set-cookie\": \"***\"}");
        assert_eq!(geometry(&report.spans), vec![(0, 2), (expected_start, 38)]);
        assert_eq!(
            report.spans[1].rule,
            if cookie_priority > set_cookie_priority {
                "short"
            } else {
                "long"
            }
        );
    }
}

#[test]
fn same_value_context_alternatives_pin_the_winners_value_extent() {
    let short = |name: &str, priority: i16| {
        let mut spec = context_value(
            name,
            "key",
            ":",
            vec![Seg::Run {
                charset: Charset::Alpha,
                min: 1,
                max: Some(1),
                maximal: false,
                capture: false,
            }],
        );
        spec.priority = priority;
        spec
    };
    let long = |name: &str, priority: i16| {
        let mut spec = context_value(name, "key", ":", vec![run(Charset::Alpha, 1, None)]);
        spec.priority = priority;
        spec
    };

    // A higher-priority shorter alternative owns the value extent; equal
    // priority still picks the longer match fail closed.
    let shorter = compile(vec![short("short", 4), long("long", 3)]);
    assert_eq!(scrub(&shorter, "key:abcdef"), "key:***bcdef");
    let equal = compile(vec![short("short", 3), long("long", 3)]);
    assert_eq!(scrub(&equal, "key:abcdef"), "key:***");

    // Every replacement mode uses the winner's capture for a same-value
    // alternative cluster.
    let token_digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "a");
    let cases = [
        (None, "key:***bcdef".to_owned()),
        (
            Some(Replace::Template("[{rule}]".to_owned())),
            "key:[short]bcdef".to_owned(),
        ),
        (
            Some(Replace::Token(None)),
            format!("key:~{token_digest}bcdef"),
        ),
        (Some(Replace::Drop), "key:bcdef".to_owned()),
        (
            Some(Replace::MaskCapture("###".to_owned())),
            "key:###bcdef".to_owned(),
        ),
    ];
    for (replace, expected) in &cases {
        let mut a = short("short", 4);
        let mut b = long("long", 3);
        a.replace = replace.clone();
        b.replace = replace.clone();
        assert_eq!(
            scrub(&compile(vec![a, b]), "key:abcdef"),
            *expected,
            "replacement {replace:?}"
        );
    }

    // An incompatible bridge over the losing tail poisons the cluster and
    // forces the whole union through every replacement mode.
    let union_digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "key:abcdef");
    let bridge_cases = [
        (None, "***".to_owned()),
        (
            Some(Replace::Template("[{rule}]".to_owned())),
            "[short]".to_owned(),
        ),
        (Some(Replace::Token(None)), format!("~{union_digest}")),
        (Some(Replace::Drop), String::new()),
        (
            Some(Replace::MaskCapture("###".to_owned())),
            "###".to_owned(),
        ),
    ];
    for (replace, expected) in &bridge_cases {
        let mut a = short("short", 4);
        let mut b = long("long", 3);
        a.replace = replace.clone();
        b.replace = replace.clone();
        let bridge = rule("bridge", literal_segments(&["bcdef"]));
        assert_eq!(
            scrub(&compile(vec![a, b, bridge]), "key:abcdef"),
            *expected,
            "bridge replacement {replace:?}"
        );
    }
}

#[test]
fn same_value_kv_alternatives_preserve_the_full_key_and_exclusions() {
    let key = || {
        kv_spec(
            "key",
            &["key"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            10,
            true,
        )
    };
    let api_key = |priority: i16| {
        kv_spec(
            "api_key",
            &["api_key"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            priority,
            true,
        )
    };

    let text = "api_key=secret";
    let report = compile(vec![key(), api_key(0)])
        .scrub_report(text)
        .expect("scan runs");
    assert_eq!(report.text, "api_key=***");
    assert_eq!(geometry(&report.spans), vec![(4, 14)]);
    assert_eq!(report.spans[0].rule, "key");

    // The longer key winning by priority still owns the full span and
    // preserves the key frame.
    let longer = compile(vec![key(), api_key(20)]);
    assert_eq!(scrub(&longer, text), "api_key=***");
    assert_eq!(
        geometry(&longer.find_spans(text, true).expect("scan runs")),
        vec![(0, 14)]
    );

    // `mask_capture` targets the value independently of `preserve_key`.
    let mut masked_key = kv_spec(
        "masked_key",
        &["key"],
        KeyMatch::Substring,
        vec![QuoteMode::Unquoted],
        10,
        false,
    );
    masked_key.replace = Some(Replace::MaskCapture("###".to_owned()));
    assert_eq!(
        scrub(&compile(vec![masked_key, api_key(0)]), text),
        "api_key=###"
    );

    // Folded and raw nested-key candidates project to the same capture
    // and closing boundary, so the shorter key still preserves the frame.
    let leading = "\u{200b}api_key=secret";
    let folded = compile(vec![key(), api_key(0)]);
    assert_eq!(
        folded
            .scrub_folded(leading, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs"),
        "\u{200b}api_key=***"
    );
    let spans = folded
        .find_spans_folded(leading, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("folded scan runs");
    assert_eq!(geometry(&spans), vec![(5, 15)]);
    assert_eq!(spans[0].rule, "key");

    // Drop and preserve_key=false are not capture-preserving alternatives.
    let mut dropped = key();
    dropped.replace = Some(Replace::Drop);
    assert_eq!(scrub(&compile(vec![dropped, api_key(0)]), text), "");
    let no_key = kv_spec(
        "key",
        &["key"],
        KeyMatch::Substring,
        vec![QuoteMode::Unquoted],
        10,
        false,
    );
    assert_eq!(scrub(&compile(vec![no_key, api_key(0)]), text), "***");

    // Different captures and closing bounds on the same field stay on the
    // fail-closed union path.
    let mixed_quotes = kv_spec(
        "password",
        &["password"],
        KeyMatch::Substring,
        vec![QuoteMode::Unquoted, QuoteMode::Double],
        10,
        true,
    );
    let nested_quotes = "password=x:password=\"secret\"";
    assert_eq!(scrub(&compile(vec![mixed_quotes]), nested_quotes), "***");

    // A kv and a context candidate for the same value are never
    // same-value alternatives, even when their value starts match.
    let cross_text = "api_password=secret";
    let kv = kv_spec(
        "kv",
        &["api_password"],
        KeyMatch::Substring,
        vec![QuoteMode::Unquoted],
        0,
        true,
    );
    let mut context_rule =
        context_value("ctx", "password", "=", vec![run(Charset::Token, 1, None)]);
    context_rule.priority = 10;
    assert_eq!(scrub(&compile(vec![context_rule, kv]), cross_text), "***");
}

#[test]
fn incompatible_cluster_members_poison_same_value_alternatives() {
    // A and B are same-value alternatives; C overlaps only B's tail and
    // must still join the provisional union cluster.
    let value_rule = |name: &str, max: usize, priority: i16| {
        let mut spec = context_value(
            name,
            "key",
            ":",
            vec![Seg::Run {
                charset: Charset::Alpha,
                min: 1,
                max: Some(max),
                maximal: true,
                capture: false,
            }],
        );
        spec.priority = priority;
        spec
    };
    let text = "key:abcdefghij";
    let a = value_rule("a", 3, 4);
    let b = value_rule("b", 6, 3);
    let c = rule("c", literal_segments(&["defghij"]));
    let report = compile(vec![a, b, c])
        .scrub_report(text)
        .expect("scan runs");
    assert_eq!(report.text, "***");
    assert_eq!(geometry(&report.spans), vec![(0, 14)]);
    assert_eq!(report.spans[0].rule, "a");

    // Poisoning is permanent: a compatible candidate arriving after the
    // incompatible one cannot restore same-value alternative selection.
    let text = "key:abcdef";
    let a = value_rule("a", 1, 10);
    let b = value_rule("b", 2, 0);
    let c = value_rule("c", 3, 0);
    let bridge = rule("bridge", literal_segments(&["key:"]));
    let mut trailing = context_value(
        "trailing",
        "ey",
        ":",
        vec![Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(6),
            maximal: true,
            capture: false,
        }],
    );
    trailing.priority = 0;
    let redactor = compile(vec![a, b, c, bridge, trailing]);
    assert_eq!(scrub(&redactor, text), "***");
    assert_eq!(
        geometry(&redactor.find_spans(text, true).expect("scan runs")),
        vec![(0, 10)]
    );
}

#[test]
fn incompatible_contained_context_candidates_still_poison_alternatives() {
    let mut nested = context_value("nested", "key", ":", vec![run(custom("abcdef:"), 1, None)]);
    if let RuleSpecKind::Context { phrases, .. } = &mut nested.kind {
        *phrases = vec!["key".to_owned(), "abc".to_owned()];
    }
    let mut short = context_value(
        "short",
        "key",
        ":",
        vec![Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(3),
            maximal: true,
            capture: false,
        }],
    );
    short.priority = 10;

    // The enclosing `key` candidate contains the `abc` candidate, but
    // their value starts differ. Containment must not discard that
    // incompatible loser before it can poison the shortened winner.
    assert_eq!(scrub(&compile(vec![nested, short]), "key:abc:def"), "***");
}

#[test]
fn incompatible_contained_kv_candidates_still_poison_alternatives() {
    let nested = kv_spec(
        "nested",
        &["api_key", "key"],
        KeyMatch::Substring,
        vec![QuoteMode::Unquoted],
        0,
        true,
    );
    let winner = kv_spec(
        "winner",
        &["key"],
        KeyMatch::Substring,
        vec![QuoteMode::Unquoted],
        10,
        true,
    );

    // The nested `key=secret` candidate has a different capture from its
    // enclosing `api_key` candidate, so it must survive containment and
    // force the union instead of preserving the outer key frame.
    assert_eq!(
        scrub(&compile(vec![nested, winner]), "api_key=key=secret"),
        "***"
    );
}

#[test]
fn contained_segment_capture_outside_covering_capture_forces_union() {
    let mut nested = rule(
        "nested",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Run {
                    charset: Charset::Alpha,
                    min: 1,
                    max: Some(1),
                    maximal: false,
                    capture: true,
                },
                Seg::Literal {
                    value: ":".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                run(custom("abcdef:"), 1, None),
            ],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    nested.replace = Some(Replace::MaskCapture("***".to_owned()));

    // The enclosing candidate captures only `a`. Its contained `bc:def`
    // candidate captures `b`, which the enclosing mask cannot cover.
    assert_eq!(scrub(&compile(vec![nested]), "a:bc:def"), "***");
}

#[test]
fn capture_coverage_guard_preserves_same_span_override_idioms() {
    let token_key = "azxdev_1234567890abcdef12345678";
    for (prefix_priority, builtin_priority, expected) in [(10, 0, "azxdev_***"), (0, 10, "***")] {
        let mut pref = prefix("token_keep", &["azxdev_"], 8);
        pref.priority = prefix_priority;
        pref.replace = Some(Replace::MaskCapture("***".to_owned()));
        let mut builtin = rule(
            "secrets",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("secret:all").expect("known preset"),
            },
        );
        builtin.priority = builtin_priority;
        assert_eq!(scrub(&compile(vec![pref, builtin]), token_key), expected);
    }

    let field = |name: &str, target: RedactTarget, priority: i16| {
        let mut spec = context_value(name, "x-api-key", ":", vec![run(Charset::Token, 1, None)]);
        if let RuleSpecKind::Context { target: t, .. } = &mut spec.kind {
            *t = target;
        }
        spec.priority = priority;
        spec
    };
    for (value_priority, full_priority, expected) in [(10, 0, "x-api-key:***"), (0, 10, "***")] {
        let value = field("value", RedactTarget::Value, value_priority);
        let full = field("full", RedactTarget::Full, full_priority);
        assert_eq!(
            scrub(&compile(vec![value, full]), "x-api-key:secret"),
            expected
        );
    }

    for (keep_priority, drop_priority, expected) in [(10, 0, "password=***"), (0, 10, "***")] {
        let keep = kv_spec(
            "keep",
            &["password"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            keep_priority,
            true,
        );
        let drop_key = kv_spec(
            "drop_key",
            &["password"],
            KeyMatch::Substring,
            vec![QuoteMode::Unquoted],
            drop_priority,
            false,
        );
        assert_eq!(
            scrub(&compile(vec![keep, drop_key]), "password=secret"),
            expected
        );
    }
}

#[test]
fn capture_coverage_guard_closes_frame_and_empty_capture_leaks() {
    let anchor = || {
        let mut spec = context_value(
            "anchor",
            "alice@example.com",
            ": ",
            vec![run(Charset::Token, 1, None)],
        );
        spec.priority = 10;
        spec
    };
    let text = "alice@example.com: secret123";

    // A disjoint PII match sits in the winner's unredacted anchor.
    let pii = || {
        rule(
            "email",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("pii:contact_email").expect("known preset"),
            },
        )
    };
    let report = compile(vec![anchor(), pii()])
        .scrub_report(text)
        .expect("scan runs");
    assert_eq!(report.text, "***");
    assert_eq!(geometry(&report.spans), vec![(0, 28)]);
    assert_eq!(report.spans[0].rule, "anchor");

    // Token rendering also digests the whole unexpanded union, not just
    // the winning capture that failed to cover the anchor's PII.
    let mut token_anchor = anchor();
    token_anchor.replace = Some(Replace::Token(None));
    let digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, text);
    assert_eq!(
        scrub(&compile(vec![token_anchor, pii()]), text),
        format!("~{digest}")
    );

    // A partial frame and capture overlap is uncovered too.
    let partial = rule("partial", literal_segments(&["alice@example.com: s"]));
    assert_eq!(scrub(&compile(vec![anchor(), partial]), text), "***");

    // An empty-capture winner cannot claim coverage over a non-empty loser.
    let mut empty_winner = context_value(
        "empty_winner",
        "key",
        ": ",
        vec![Seg::Run {
            charset: Charset::Token,
            min: 0,
            max: Some(0),
            maximal: true,
            capture: false,
        }],
    );
    empty_winner.priority = 10;
    let prefix_loser = rule("prefix_loser", literal_segments(&["key: "]));
    assert_eq!(
        scrub(&compile(vec![empty_winner, prefix_loser]), "key: "),
        "***"
    );

    // An empty-capture loser covers zero bytes and does not force fallback.
    let mut winner = context_value("winner", "key", ": ", vec![run(Charset::Token, 1, None)]);
    winner.priority = 10;
    let mut empty_loser = context_value(
        "empty_loser",
        "key",
        ":",
        vec![Seg::Run {
            charset: Charset::Token,
            min: 0,
            max: Some(0),
            maximal: true,
            capture: false,
        }],
    );
    empty_loser.priority = 0;
    assert_eq!(
        scrub(&compile(vec![winner, empty_loser]), "key: secret"),
        "key: ***"
    );

    // A frame-preserving loser with a shifted capture start is uncovered.
    let mut winner = context_value("winner", "key", ": ", vec![run(Charset::Token, 1, None)]);
    winner.priority = 10;
    let mut shifted = context_value(
        "shifted",
        "key",
        ":",
        vec![Seg::Literal {
            value: " secret".to_owned(),
            case_insensitive: false,
            capture: false,
        }],
    );
    shifted.priority = 0;
    assert_eq!(scrub(&compile(vec![winner, shifted]), "key: secret"), "***");

    // A builtin or literal wholly inside the winner's capture keeps the
    // frame because every loser window is covered.
    let token_key = "azxdev_1234567890abcdef12345678";
    let kv = kv_spec(
        "kv",
        &["password"],
        KeyMatch::Substring,
        vec![QuoteMode::Unquoted],
        10,
        true,
    );
    let builtin = rule(
        "secrets",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("secret:all").expect("known preset"),
        },
    );
    assert_eq!(
        scrub(
            &compile(vec![kv, builtin]),
            &format!("password={token_key}")
        ),
        "password=***"
    );

    let mut winner = context_value("winner", "key", ": ", vec![run(Charset::Token, 1, None)]);
    winner.priority = 10;
    let inner = rule("inner", literal_segments(&["secret"]));
    assert_eq!(
        scrub(&compile(vec![winner, inner]), "key: super-secret"),
        "key: ***"
    );

    // An empty-capture Context(Value) winner sharing cap.start with a
    // non-empty Context(Value) loser cannot qualify as a same-value
    // alternative; it falls back to the fail-closed union instead of
    // leaving the loser's value in the clear.
    let empty_value_seg = || {
        vec![Seg::Run {
            charset: Charset::Token,
            min: 0,
            max: Some(0),
            maximal: true,
            capture: false,
        }]
    };
    let mut empty_winner = context_value("empty_winner", "key", ": ", empty_value_seg());
    empty_winner.priority = 10;
    let mut non_empty_loser = context_value(
        "non_empty_loser",
        "key",
        ": ",
        vec![run(Charset::Token, 1, None)],
    );
    non_empty_loser.priority = 0;
    let report = compile(vec![empty_winner, non_empty_loser])
        .scrub_report("key: secret")
        .expect("scan runs");
    assert_eq!(report.text, "***");
    assert_eq!(geometry(&report.spans), vec![(0, 11)]);
    assert_eq!(report.spans[0].rule, "empty_winner");

    // Reversing priorities: a non-empty Context(Value) winner sharing exact
    // cap.start with an empty-capture Context(Value) loser still preserves
    // its frame because the empty loser covers zero bytes.
    let mut non_empty_winner = context_value(
        "non_empty_winner",
        "key",
        ": ",
        vec![run(Charset::Token, 1, None)],
    );
    non_empty_winner.priority = 10;
    let mut empty_same_start_loser =
        context_value("empty_same_start_loser", "key", ": ", empty_value_seg());
    empty_same_start_loser.priority = 0;
    assert_eq!(
        scrub(
            &compile(vec![non_empty_winner, empty_same_start_loser]),
            "key: secret"
        ),
        "key: ***"
    );

    // Two same-span empty-capture Context(Value) rules on "key: " and a
    // solo empty-capture rule on "key: " both preserve the frame.
    let mut empty_high = context_value("empty_high", "key", ": ", empty_value_seg());
    empty_high.priority = 10;
    let mut empty_low = context_value("empty_low", "key", ": ", empty_value_seg());
    empty_low.priority = 0;
    assert_eq!(
        scrub(&compile(vec![empty_high, empty_low]), "key: "),
        "key: ***"
    );
    let solo_empty = context_value("solo_empty", "key", ": ", empty_value_seg());
    assert_eq!(scrub(&compile(vec![solo_empty]), "key: "), "key: ***");

    // A nullable Context(Value) rule (min: 0) on a folded leading-invisible
    // value produces an empty raw capture and a non-empty folded capture;
    // the non-empty folded winner preserves the frame and masks the secret.
    let nullable = context_value("nullable", "key", ": ", vec![run(Charset::Token, 0, None)]);
    assert_eq!(
        compile(vec![nullable])
            .scrub_folded(
                "key: \u{200b}secret",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect("folded scan runs"),
        "key: ***"
    );
}

#[test]
fn enclosing_matches_survive_inner_substring_patterns() {
    for prefixes in [["key", "api-key-"], ["api-key-", "key"]] {
        let mut spec = prefix("p", &prefixes, 4);
        if let RuleSpecKind::Prefix { left, .. } = &mut spec.kind {
            *left = Boundary::Word;
        }
        let redactor = compile(vec![spec]);
        let report = redactor.scrub_report("api-key-12345").expect("scan runs");
        assert_eq!(report.text, "***", "prefixes {prefixes:?}");
        assert_eq!(geometry(&report.spans), vec![(0, 13)]);
    }

    for phrases in [["cookie", "set-cookie:"], ["set-cookie:", "cookie"]] {
        let spec = rule(
            "c",
            RuleSpecKind::Context {
                phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
                value_segments: vec![run(Charset::Token, 4, None)],
                sep_chars: ": ".to_owned(),
                max_sep_bytes: 2,
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Full,
            },
        );
        let report = compile(vec![spec])
            .scrub_report("set-cookie: abcd")
            .expect("scan runs");
        assert_eq!(report.text, "***", "phrases {phrases:?}");
        assert_eq!(geometry(&report.spans), vec![(0, 16)]);
    }

    // The folded lane keeps the enclosing match as well, including when
    // the inner match ends earlier in folded coordinates.
    for prefixes in [["key", "api-key-"], ["api-key-", "key"]] {
        let mut spec = prefix("p", &prefixes, 4);
        if let RuleSpecKind::Prefix { left, .. } = &mut spec.kind {
            *left = Boundary::Word;
        }
        let redactor = compile(vec![spec]);
        assert_eq!(
            redactor
                .scrub_folded(
                    "api-\u{200b}key-12345",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "***",
            "folded prefixes {prefixes:?}"
        );
    }
    for phrases in [["cookie", "set-cookie:"], ["set-cookie:", "cookie"]] {
        let spec = rule(
            "c",
            RuleSpecKind::Context {
                phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
                value_segments: vec![run(Charset::Token, 4, None)],
                sep_chars: ": ".to_owned(),
                max_sep_bytes: 2,
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Full,
            },
        );
        let redactor = compile(vec![spec]);
        assert_eq!(
            redactor
                .scrub_folded(
                    "set-\u{200b}cookie: abcd",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "***",
            "folded phrases {phrases:?}"
        );
    }
}

#[test]
fn equal_end_suffix_patterns_respect_rejection_and_allowlists() {
    for prefixes in [["key-", "api-key-"], ["api-key-", "key-"]] {
        let mut spec = prefix("p", &prefixes, 4);
        if let RuleSpecKind::Prefix { left, .. } = &mut spec.kind {
            *left = Boundary::Word;
        }
        assert_eq!(
            scrub(&compile(vec![spec]), "api-key-12345"),
            "***",
            "prefixes {prefixes:?}"
        );

        let mut allowed = prefix("p", &prefixes, 4);
        if let RuleSpecKind::Prefix { left, .. } = &mut allowed.kind {
            *left = Boundary::Word;
        }
        allowed.allow_exact = vec!["api-key-12345".to_owned()];
        assert_eq!(
            scrub(&compile(vec![allowed]), "api-key-12345"),
            "api-***",
            "allowlisted enclosing prefix {prefixes:?}"
        );
        let mut folded = prefix("p", &prefixes, 4);
        if let RuleSpecKind::Prefix { left, .. } = &mut folded.kind {
            *left = Boundary::Word;
        }
        assert_eq!(
            compile(vec![folded])
                .scrub_folded(
                    "api-\u{200b}key-12345",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "***",
            "folded equal-end prefixes {prefixes:?}"
        );
    }

    let equal_end_context = |phrases: &[&str]| {
        rule(
            "c",
            RuleSpecKind::Context {
                phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
                value_segments: vec![run(Charset::Token, 4, None)],
                sep_chars: ": ".to_owned(),
                max_sep_bytes: 2,
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Full,
            },
        )
    };
    for phrases in [["cookie", "set-cookie"], ["set-cookie", "cookie"]] {
        assert_eq!(
            scrub(
                &compile(vec![equal_end_context(&phrases)]),
                "set-cookie: abcd"
            ),
            "***",
            "phrases {phrases:?}"
        );
        let mut allowed = equal_end_context(&phrases);
        allowed.allow_exact = vec!["set-cookie: abcd".to_owned()];
        assert_eq!(
            scrub(&compile(vec![allowed]), "set-cookie: abcd"),
            "set-***",
            "allowlisted enclosing context {phrases:?}"
        );
        assert_eq!(
            compile(vec![equal_end_context(&phrases)])
                .scrub_folded(
                    "set-\u{200b}cookie: abcd",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                )
                .expect("folded scan runs"),
            "***",
            "folded equal-end context {phrases:?}"
        );
    }

    // A validator-rejected enclosing literal leaves the inner suffix
    // match enumerable.
    let mut card = literals("card", &["378282246310005", "card-378282246310005"]);
    card.validator = Some(Validator::Luhn);
    assert_eq!(
        scrub(&compile(vec![card]), "card-378282246310005"),
        "card-***"
    );
}

#[test]
fn allowlisted_and_rejected_high_priority_alternatives_disappear_before_clustering() {
    let specs = |mut full: RuleSpec| {
        let mut peel = json_array_context("prefix_peel", 3, true);
        peel.priority = 3;
        full.priority = 4;
        vec![full, peel]
    };
    let text = "{\"set-cookie\": [\"session=abc; Path=/\"]}";

    let mut full = json_array_context("full_array", 4, false);
    full.allow_exact = vec!["SET-COOKIE\": [\"SESSION=ABC; PATH=/\"]".to_owned()];
    full.allow_case_insensitive = true;
    let report = compile(specs(full)).scrub_report(text).expect("scan runs");
    assert_eq!(report.text, "{\"set-cookie\": \"***\"");
    assert_eq!(geometry(&report.spans), vec![(2, 39)]);
    assert_eq!(report.spans[0].rule, "prefix_peel");

    let mut rejected = json_array_context("full_array", 4, false);
    rejected.validator = Some(Validator::HasDigit);
    let report = compile(specs(rejected))
        .scrub_report(text)
        .expect("scan runs");
    assert_eq!(report.text, "{\"set-cookie\": \"***\"");
    assert_eq!(geometry(&report.spans), vec![(2, 39)]);
    assert_eq!(report.spans[0].rule, "prefix_peel");
}

#[test]
fn same_value_alternative_provenance_keeps_loser_only_outer_bytes_intact() {
    let text = "{\"set-cookie\": [\"session=abc; Path=/\"]}";
    let mut close = rule("close", literal_segments(&["}"]));
    close.stage = 1;
    close.replace = Some(Replace::Literal("]".to_owned()));
    let specs = vec![
        json_array_context("full_array", 4, false),
        json_array_context("prefix_peel", 3, true),
        close,
    ];
    let redactor = compile(specs);
    let report = redactor.scrub_report(text).expect("scan runs");
    assert_eq!(report.text, "{\"set-cookie\": \"***\"]");
    assert_eq!(geometry(&report.spans), vec![(2, 38), (38, 39)]);
    assert_eq!(report.spans[1].rule, "close");

    // A later-stage edit wholly inside a losing nested phrase's prefix
    // also maps back to the input rather than to the narrowed winner.
    let mut short = json_array_context("short", 10, false);
    if let RuleSpecKind::Context { phrases, .. } = &mut short.kind {
        *phrases = vec!["cookie\"".to_owned()];
    }
    let mut long = json_array_context("long", 0, false);
    if let RuleSpecKind::Context { phrases, .. } = &mut long.kind {
        *phrases = vec!["set-cookie\"".to_owned()];
    }
    let mut lost_prefix = rule("lost_prefix", literal_segments(&["set-"]));
    lost_prefix.stage = 1;
    lost_prefix.replace = Some(Replace::Literal("<".to_owned()));
    let redactor = compile(vec![short, long, lost_prefix]);
    let report = redactor.scrub_report(text).expect("scan runs");
    assert_eq!(report.text, "{\"<cookie\": \"***\"}");
    assert_eq!(geometry(&report.spans), vec![(2, 6), (6, 38)]);
    assert_eq!(report.spans[0].rule, "lost_prefix");
    assert_eq!(report.spans[1].rule, "short");

    // An unrelated trailing invisible forces both folded and raw lanes
    // without expanding the later prefix match across a deletion gap.
    let trailing = "{\"set-cookie\": [\"session=abc; Path=/\"]}\u{200b}";
    assert_eq!(
        redactor
            .scrub_folded(trailing, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs"),
        "{\"<cookie\": \"***\"}\u{200b}"
    );
    let folded = redactor
        .find_spans_folded(trailing, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("folded scan runs");
    assert_eq!(geometry(&folded), vec![(2, 6), (6, 38)]);
    assert_eq!(folded[0].rule, "lost_prefix");
    assert_eq!(folded[1].rule, "short");

    // A masked surrogate in the same stage's tail survives the splice
    // with its printability position carried into the later stage.
    let mut ak = prefix("ak", &["ak-"], 4);
    ak.stage = 1;
    let redactor = compile(vec![
        json_array_context("full_array", 4, false),
        json_array_context("prefix_peel", 3, true),
        ak,
    ]);
    let text = "{\"set-cookie\": [\"session=abc; Path=/\"]} ak-\u{fffd}abc12345";
    let masked_position = text
        .chars()
        .position(|scalar| scalar == '\u{fffd}')
        .expect("the fixture carries the surrogate");
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position],)
            .expect("folded scan runs"),
        "{\"set-cookie\": \"***\"} ***"
    );
}

#[test]
fn a_token_digests_the_merged_union_slice() {
    let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
    outer.priority = 10;
    outer.replace = Some(Replace::Token(None));
    let inner = rule("inner", literal_segments(&["fghijklmno"]));
    let redactor = compile(vec![outer, inner]);
    let digest = pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "abcdefghijklmno");
    assert_eq!(scrub(&redactor, "abcdefghijklmno!"), format!("~{digest}!"));
}
