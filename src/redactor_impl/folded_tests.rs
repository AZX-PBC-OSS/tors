//! Folded-scan unit tests: multi-stage projection, round convergence,
//! provenance, and origin-map invariants. Helpers shared with the sibling
//! redactor unit tests come from `tests`.

use super::tests::*;
use super::*;

fn folded_dropping_modes() -> Vec<fold_impl::Mode> {
    #[cfg(feature = "fold")]
    {
        vec![
            fold_impl::Mode::AsciiPrintable,
            fold_impl::Mode::NfkcRenderless,
        ]
    }
    #[cfg(not(feature = "fold"))]
    {
        vec![fold_impl::Mode::AsciiPrintable]
    }
}

fn staged_kv(
    name: &str,
    keys: &[&str],
    stage: u8,
    anchors: &[Anchor],
    allow_spaces: bool,
) -> RuleSpec {
    let mut spec = rule(
        name,
        RuleSpecKind::Kv {
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: anchors.to_vec(),
            allow_spaces,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    spec.stage = stage;
    spec
}

#[test]
fn folded_multistage_projection_preserves_safe_frames_in_every_fold_mode() {
    let mut oauth = builtin_rule("oauth", "log:oauth_tokens");
    oauth.stage = 0;
    let redactor = compile(vec![
        oauth,
        staged_kv(
            "password_kv",
            &["password"],
            1,
            &[Anchor::Header, Anchor::Conninfo],
            true,
        ),
    ]);
    let text = "access_token: tok123\npassword: pwd123";
    for mode in fold_modes() {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs");
        assert!(!out.contains("pwd123"), "leaked in {mode:?}: {out:?}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, false, None)
                .expect("rescan runs"),
            out,
            "not a fixed point in {mode:?}"
        );
    }
}

#[test]
fn folded_multistage_projection_keeps_later_non_builtin_kv_secret_redacted() {
    let redactor = compile(vec![
        staged_kv(
            "token_kv",
            &["token"],
            0,
            &[Anchor::Query, Anchor::Conninfo],
            true,
        ),
        staged_kv(
            "password_kv",
            &["password"],
            1,
            &[Anchor::Query, Anchor::Conninfo],
            true,
        ),
    ]);
    for text in [
        "token: tok123\npassword: pwd123",
        "token: tok123\npassword = pwd123",
    ] {
        let raw_expected = text.replace("tok123", "***").replace("pwd123", "***");
        assert_eq!(scrub(&redactor, text), raw_expected);
        let out = redactor
            .scrub_folded(
                text,
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                false,
                None,
            )
            .expect("folded scrub runs");
        assert!(!out.contains("pwd123"), "{out:?}");
        assert_eq!(out, "token: ***", "{text:?}");
        assert_eq!(
            redactor
                .scrub_folded(
                    &out,
                    fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                    false,
                    None,
                )
                .expect("rescan runs"),
            out
        );
    }
}

#[test]
fn folded_partial_frame_projection_supports_every_replacement_kind() {
    let replacements = [
        (Replace::Literal("***".to_owned()), "***".to_owned()),
        (
            Replace::Template("<{label}>".to_owned()),
            "<password_kv>".to_owned(),
        ),
        (
            Replace::Token(None),
            format!(
                "~{}",
                pii_impl::token_digest(REDACTOR_DEFAULT_SALT, "*** pwd123")
            ),
        ),
        (Replace::Drop, String::new()),
        (
            Replace::MaskCapture("[masked]".to_owned()),
            "[masked]".to_owned(),
        ),
    ];
    for (replace, rendered) in replacements {
        let mut oauth = builtin_rule("oauth", "log:oauth_tokens");
        oauth.stage = 0;
        let mut password = staged_kv(
            "password_kv",
            &["password"],
            1,
            &[Anchor::Header, Anchor::Conninfo],
            true,
        );
        password.replace = Some(replace);
        let redactor = compile(vec![oauth, password]);
        let text = "access_token: tok123\npassword: pwd123";
        assert!(!scrub(&redactor, text).contains("pwd123"));
        let out = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scrub runs");
        assert_eq!(out, format!("access_token: {rendered}"));
        assert!(!out.contains("pwd123"));
    }
}

#[test]
fn folded_multistage_projection_covers_segment_and_url_rules() {
    let mut early = prefix("tok", &["tok-"], 3);
    early.stage = 0;
    let mut segment = rule(
        "segment",
        literal_segments(&["https://secret.example/path"]),
    );
    segment.stage = 1;
    let redactor = compile(vec![early, segment]);
    let text = "tok-123\nhttps://secret.example/path";
    assert!(!scrub(&redactor, text).contains("secret.example"));
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert!(!out.contains("secret.example"), "{out:?}");
    assert!(
        redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("resolved spans run")
            .iter()
            .any(|span| span.rule == "segment")
    );

    let mut early = prefix("tok", &["tok-"], 3);
    early.stage = 0;
    let mut url = url_rule("url", &["https"], &[]);
    url.stage = 1;
    let redactor = compile(vec![early, url]);
    let text = "tok-123\nhttps://user:secret@example.test/path";
    assert!(!scrub(&redactor, text).contains("user:secret"));
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert!(!out.contains("user:secret"), "{out:?}");
    assert_eq!(out, "***");
    assert_eq!(
        redactor
            .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("rescan runs"),
        out
    );
    assert!(
        redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("resolved spans run")
            .iter()
            .any(|span| span.rule == "url")
    );
}

#[test]
fn folded_multistage_non_separator_overlap_keeps_later_kv_secret_redacted() {
    let mut bad = literals("bad", &["foo_pass"]);
    bad.stage = 0;
    let mut pw = staged_kv("pw", &["password"], 1, &[], true);
    if let RuleSpecKind::Kv { key_match, .. } = &mut pw.kind {
        *key_match = KeyMatch::Segment;
    }
    let redactor = compile(vec![bad, pw]);
    let text = "f\u{200b}oo_password: pwd123";
    let modes = [
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
        fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
    ];
    for mode in modes {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs");
        assert!(!out.contains("pwd123"), "{mode:?} -> {out:?}");
        assert_eq!(out, "***", "{mode:?}");
        let spans = redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("resolved spans run");
        assert!(
            spans
                .iter()
                .any(|span| span.rule == "pw" && (span.start, span.end) == (0, 21)),
            "{mode:?} spans: {spans:?}"
        );
    }
}

#[test]
fn folded_multistage_replacement_created_anchor_keeps_kv_secret_redacted() {
    let mut wide = prefix("wide", &["sk-"], 4);
    wide.stage = 0;
    wide.replace = Some(Replace::Literal("***".to_owned()));
    let mut plant = prefix("plant", &["sk-"], 1);
    plant.stage = 0;
    plant.replace = Some(Replace::Literal("password:".to_owned()));
    let mut kv = staged_kv(
        "password_kv",
        &["password"],
        1,
        &[Anchor::Header, Anchor::Conninfo],
        true,
    );
    kv.stage = 1;
    let redactor = compile(vec![wide, plant, kv]);
    let text = "sk-a\tpwd:secret";
    for mode in folded_dropping_modes() {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs");
        assert!(!out.contains("secret"), "{mode:?}: {out:?}");
        assert_eq!(out, "***", "{mode:?}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, false, None)
                .expect("rescan runs"),
            out
        );
        let resolved = redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("resolved spans run");
        assert!(
            resolved.iter().any(|span| span.rule == "password_kv"),
            "{mode:?} resolved spans: {resolved:?}"
        );
        let unresolved = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("unresolved spans run");
        assert!(
            unresolved.iter().all(|span| span.rule != "password_kv"),
            "{mode:?} unresolved spans: {unresolved:?}"
        );
    }
}

#[test]
fn folded_multiround_single_stage_replacement_anchor_keeps_kv_secret_redacted() {
    let mut wide = prefix("wide", &["sk-"], 4);
    wide.replace = Some(Replace::Literal("***".to_owned()));
    let mut plant = prefix("plant", &["sk-"], 1);
    plant.replace = Some(Replace::Literal("password:".to_owned()));
    let mut kv = staged_kv(
        "password_kv",
        &["password"],
        0,
        &[Anchor::Header, Anchor::Conninfo],
        true,
    );
    kv.stage = 0;
    let redactor = CompiledRedactor::compile_with_options(vec![wide, plant, kv], round_options(2))
        .expect("specs compile");
    let text = "sk-a\tpwd:secret";
    for mode in folded_dropping_modes() {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs");
        assert!(!out.contains("secret"), "{mode:?}: {out:?}");
        assert_eq!(out, "***", "{mode:?}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, false, None)
                .expect("rescan runs"),
            out
        );
    }
}

#[test]
fn folded_multiround_shadow_stays_live_after_pre_divergence_changes() {
    let seed = rewrite("seed", 0, "seed", "sk-a\tpwd:secret");
    let mut wide = prefix("wide", &["sk-"], 4);
    wide.replace = Some(Replace::Literal("***".to_owned()));
    let mut plant = prefix("plant", &["sk-"], 1);
    plant.replace = Some(Replace::Literal("password:".to_owned()));
    let fold_only = rewrite("fold_only", 1, "foldme", "F");
    let password = staged_kv(
        "password_kv",
        &["password"],
        2,
        &[Anchor::Header, Anchor::Conninfo],
        true,
    );
    let redactor = with_rounds(vec![seed, wide, plant, fold_only, password], 2);
    let text = "seed fold\u{200b}me";
    let raw = scrub(&redactor, text);
    assert!(
        raw.contains("password:"),
        "raw cascade did not run: {raw:?}"
    );
    assert!(!raw.contains("secret"), "raw pipeline leaked: {raw:?}");
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert!(!out.contains("secret"), "folded pipeline leaked: {out:?}");
    assert!(
        redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("resolved spans run")
            .iter()
            .any(|span| span.rule == "password_kv")
    );
    assert_eq!(
        redactor
            .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("rescan runs"),
        out
    );
}

#[test]
fn folded_multistage_context_rule_secret_redacted() {
    let mut ctx = context(
        "secret_ctx",
        &["secret"],
        vec![run(Charset::Token, 1, None)],
    );
    ctx.stage = 1;
    let redactor = compile(vec![
        staged_kv(
            "token_kv",
            &["token"],
            0,
            &[Anchor::Query, Anchor::Conninfo],
            true,
        ),
        ctx,
    ]);
    let text = "token: tok123\nsecret val999";
    assert!(!scrub(&redactor, text).contains("val999"));
    for mode in [
        fold_impl::Mode::AsciiPrintable,
        fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
    ] {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs");
        assert!(!out.contains("val999"), "{mode:?}: {out:?}");
        assert_eq!(out, "token: ***", "{mode:?}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, false, None)
                .expect("rescan runs"),
            out
        );
    }
}

#[test]
fn folded_four_stage_chain_keeps_every_later_secret_redacted() {
    let mut stage_rules = Vec::new();
    let prefixes = [("aa", "aa-"), ("bb", "bb-"), ("cc", "cc-"), ("dd", "dd-")];
    for (stage, (name, prefix_text)) in prefixes.iter().enumerate() {
        let mut spec = prefix(name, &[*prefix_text], 3);
        spec.stage = stage as u8;
        stage_rules.push(spec);
    }
    let redactor = compile(stage_rules);
    let text = "aa-111\nbb-222\ncc-333\ndd-444";
    for mode in [
        fold_impl::Mode::AsciiPrintable,
        fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
    ] {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs");
        for secret in ["111", "222", "333", "444"] {
            assert!(!out.contains(secret), "{mode:?} leaked {secret}: {out:?}");
        }
        assert_eq!(out, "***", "{mode:?}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, false, None)
                .expect("rescan runs"),
            out,
            "not a fixed point in {mode:?}"
        );
    }
}

#[test]
fn folded_multiround_confirm_refuses_when_raw_shadow_still_changes() {
    let specs = || {
        vec![
            literals("swallow", &["foldmeseed"]),
            rewrite("forward", 0, "x", "y"),
            rewrite("seed", 1, "seed", "x"),
            rewrite("back", 1, "y", "x"),
        ]
    };
    let text = "fold\u{200b}me\nseed";
    let folded = compile(specs());
    assert_eq!(
        folded
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("the folded lane is fixed"),
        "***"
    );
    let redactor = with_rounds(specs(), 2);
    let error = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the diverged raw lane keeps changing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert!(error.is_limit_exceeded());
}

#[test]
fn folded_multiround_folded_growth_refuses_fail_closed() {
    let secret = "sk-live-SUPERSECRET987654";
    let folded_secret = "sk-live-\u{200b}SUPERSECRET987654";
    let specs = || {
        vec![
            rewrite("seed_stage", 2, secret, "TRIGGER"),
            rewrite("burst_expand", 1, "TRIGGER", &"Z".repeat(35_000)),
        ]
    };
    let redactor = with_rounds(specs(), 2);
    let input = format!("{secret} {folded_secret}");
    let error = redactor
        .scrub_folded(&input, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("folded growth refuses");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert!(
        !error.message().contains("SUPERSECRET") && !error.message().contains("TRIGGER"),
        "{}",
        error.message()
    );
    let redacted = CompiledRedactor::compile_with_options(
        specs(),
        CompiledRedactorOptions {
            max_rounds: 2,
            limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("specs compile");
    let out = redacted
        .scrub_folded(&input, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("policy answers");
    assert_eq!(out, "[overflow]");
    assert!(!out.contains("SUPERSECRET"));
}

#[test]
fn folded_multiround_raw_shadow_growth_refuses_fail_closed() {
    let specs = || {
        vec![
            literals("swallow", &["foldmeseedseed"]),
            rewrite("expand", 0, "TRIGGER", &"Z".repeat(35_000)),
            rewrite("seed", 1, "seed", "TRIGGER"),
        ]
    };
    let text = "fold\u{200b}me\nseed\nseed";
    let folded = compile(specs());
    assert_eq!(
        folded
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("the folded lane is fixed"),
        "***"
    );
    let redactor = with_rounds(specs(), 2);
    let error = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("raw shadow growth exceeds its own ceiling");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert!(error.is_limit_exceeded());
}

#[test]
#[cfg(feature = "fold")]
fn folded_multistage_budget_does_not_charge_raw_shadow_spans() {
    let redactor = CompiledRedactor::compile(
        vec![
            staged_kv(
                "token_kv",
                &["token"],
                0,
                &[Anchor::Query, Anchor::Conninfo],
                true,
            ),
            staged_kv(
                "password_kv",
                &["password"],
                1,
                &[Anchor::Query, Anchor::Conninfo],
                true,
            ),
        ],
        None,
        Some(1),
    )
    .expect("specs compile");
    let text = "token: tok123\npassword=pwd123";
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::NfkcRenderless, false, None)
        .expect("one merged folded span fits the budget");
    assert!(!out.contains("pwd123"), "{out:?}");
    assert_eq!(out, "token: ***");
}

#[test]
fn folded_multistage_span_limit_refuses_case1_without_leaking() {
    let specs = || {
        let mut oauth = builtin_rule("oauth", "log:oauth_tokens");
        oauth.stage = 0;
        vec![
            oauth,
            staged_kv(
                "password_kv",
                &["password"],
                1,
                &[Anchor::Header, Anchor::Conninfo],
                true,
            ),
        ]
    };
    let text = "access_token: tok123\npassword: pwd123";
    let thrown = CompiledRedactor::compile_with_options(
        specs(),
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("specs compile");
    let error = thrown
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the projected edit exceeds one span");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
    let redacted = CompiledRedactor::compile_with_options(
        specs(),
        CompiledRedactorOptions {
            max_spans: Some(1),
            limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("specs compile");
    let out = redacted
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("policy answers");
    assert_eq!(out, "[overflow]");
    assert!(!out.contains("pwd123"));
}

#[test]
fn folded_multistage_allowlist_and_validator_filters_survive_projection() {
    let mut allowed = staged_kv(
        "allowed_kv",
        &["password"],
        1,
        &[Anchor::Header, Anchor::Conninfo],
        true,
    );
    allowed.allow_exact = vec!["pwd123".to_owned()];
    let mut oauth = builtin_rule("oauth", "log:oauth_tokens");
    oauth.stage = 0;
    let redactor = compile(vec![oauth, allowed]);
    let text = "access_token: tok123\npassword: pwd123";
    assert!(scrub(&redactor, text).contains("pwd123"));
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert!(
        out.contains("pwd123"),
        "allowlisted value must stay clear: {out:?}"
    );
    assert!(!out.contains("tok123"));

    let mut validated = staged_kv(
        "validated_kv",
        &["password"],
        1,
        &[Anchor::Header, Anchor::Conninfo],
        true,
    );
    validated.validator = Some(Validator::HasDigit);
    let mut oauth = builtin_rule("oauth", "log:oauth_tokens");
    oauth.stage = 0;
    let redactor = compile(vec![oauth, validated]);
    let text = "access_token: tok123\npassword: pwdabc";
    assert!(scrub(&redactor, text).contains("pwdabc"));
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert!(
        out.contains("pwdabc"),
        "failing validator must stay clear: {out:?}"
    );
    assert!(!out.contains("tok123"));
}

#[test]
fn folded_multistage_evasion_controls_stay_fail_closed() {
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.stage = 0;
    let mut sub = literals("sub", &["abc"]);
    sub.stage = 1;
    let redactor = compile(vec![sk, sub]);
    let out = redactor
        .scrub_folded(
            "sk-1234\tabc5678",
            fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
            false,
            None,
        )
        .expect("folded scrub runs");
    assert!(!out.contains("5678"), "{out:?}");
    assert_eq!(out, "***");

    let redactor = compile(vec![
        staged_kv(
            "token_kv",
            &["token"],
            0,
            &[Anchor::Query, Anchor::Conninfo],
            true,
        ),
        staged_kv(
            "password_kv",
            &["password"],
            1,
            &[Anchor::Query, Anchor::Conninfo],
            true,
        ),
    ]);
    let text = "token: tok\t123\npassword: pwd123";
    for mode in [
        fold_impl::Mode::AsciiPrintable,
        fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
    ] {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs");
        assert!(!out.contains("123"), "{mode:?}: {out:?}");
        assert!(!out.contains("pwd123"), "{mode:?}: {out:?}");
        assert_eq!(out, "token: ***", "{mode:?}");
    }
    #[cfg(feature = "fold")]
    {
        let out = redactor
            .scrub_folded(text, fold_impl::Mode::NfkcRenderless, false, None)
            .expect("folded scrub runs");
        assert!(!out.contains("123"), "{out:?}");
        assert!(!out.contains("pwd123"), "{out:?}");
        assert_eq!(out, "token: ***");
    }
}

#[test]
fn folded_same_stage_fold_only_alternative_preserves_raw_value_coverage() {
    let mut short = context_value(
        "short",
        "key",
        ":",
        vec![Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(1),
            maximal: true,
            capture: false,
        }],
    );
    short.priority = 10;
    let long = context_value(
        "long",
        "k\u{200b}ey",
        ":",
        vec![run(Charset::Alpha, 1, None)],
    );
    let redactor = compile(vec![short, long]);
    let text = "k\u{200b}ey:abcdef";
    assert_eq!(scrub(&redactor, text), "k\u{200b}ey:***");

    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");

    assert!(!out.contains("bcdef"), "{out:?}");
    assert_eq!(
        redactor
            .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("rescan runs"),
        out
    );
}

#[test]
fn folded_same_stage_fold_only_capture_preserves_raw_full_coverage() {
    let mut full = context_value(
        "full",
        "s\u{200b}ecret",
        ":",
        vec![run(Charset::Token, 1, None)],
    );
    if let RuleSpecKind::Context { target, .. } = &mut full.kind {
        *target = RedactTarget::Full;
    }
    let mut value = context_value("value", "secret", ":", vec![run(Charset::Token, 1, None)]);
    value.priority = 10;
    let redactor = compile(vec![full, value]);
    let text = "s\u{200b}ecret:value";
    assert_eq!(scrub(&redactor, text), "***");

    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");

    assert!(!out.contains("s\u{200b}ecret"), "{out:?}");
    assert_eq!(
        redactor
            .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("rescan runs"),
        out
    );
}

#[test]
fn folded_projection_blocks_fold_only_same_value_narrowing() {
    let mut reveal = literals("reveal", &["foldme"]);
    reveal.stage = 0;
    let mut short = context_value(
        "short",
        "key",
        ":",
        vec![Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(1),
            maximal: true,
            capture: false,
        }],
    );
    short.stage = 1;
    short.priority = 10;
    let mut long = context_value(
        "long",
        "k\u{200b}ey",
        ":",
        vec![run(Charset::Alpha, 1, None)],
    );
    long.stage = 1;
    let redactor = compile(vec![reveal, short, long]);
    let text = "fold\u{200b}me k\u{200b}ey:abcdef";
    assert!(!scrub(&redactor, text).contains("bcdef"));
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert_eq!(out, "*** ***");
    assert!(!out.contains("bcdef"), "{out:?}");
}

#[test]
fn folded_projection_blocks_fold_created_boundary_narrowing() {
    let mut reveal = literals("reveal", &["foldme"]);
    reveal.stage = 0;
    reveal.replace = Some(Replace::Drop);
    let mut short = context_value(
        "short",
        "key",
        ":",
        vec![Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(1),
            maximal: true,
            capture: false,
        }],
    );
    short.stage = 1;
    short.priority = 10;
    if let RuleSpecKind::Context { left, .. } = &mut short.kind {
        *left = Boundary::Word;
    }
    let mut long = context_value("long", "key", ":", vec![run(Charset::Token, 1, None)]);
    long.stage = 1;
    let redactor = compile(vec![reveal, short, long]);
    let text = "fold\u{200b}mekey:abcdef";
    assert_eq!(scrub(&redactor, text), "fold\u{200b}mekey:***");
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert_eq!(out, "***");
    assert!(!out.contains("bcdef"));
    assert_eq!(
        redactor
            .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("rescan runs"),
        out
    );
}

#[test]
fn folded_projection_blocks_fold_only_same_span_capture_override() {
    let mut reveal = literals("reveal", &["foldme"]);
    reveal.stage = 0;
    let mut full = context_value(
        "full",
        "s\u{200b}ecret",
        ":",
        vec![run(Charset::Token, 1, None)],
    );
    full.stage = 1;
    if let RuleSpecKind::Context { target, .. } = &mut full.kind {
        *target = RedactTarget::Full;
    }
    let mut value = context_value("value", "secret", ":", vec![run(Charset::Token, 1, None)]);
    value.stage = 1;
    value.priority = 10;
    let redactor = compile(vec![reveal, full, value]);
    let text = "fold\u{200b}me s\u{200b}ecret:value";
    assert_eq!(scrub(&redactor, text), "fold\u{200b}me ***");
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert_eq!(out, "*** ***");
    assert!(!out.contains("s\u{200b}ecret"), "{out:?}");
}

#[test]
fn folded_projection_preserves_raw_same_value_alternatives() {
    let mut reveal = literals("reveal", &["foldme"]);
    reveal.stage = 0;
    let mut short = context_value(
        "short",
        "key",
        ":",
        vec![Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(1),
            maximal: true,
            capture: false,
        }],
    );
    short.stage = 1;
    short.priority = 10;
    let mut long = context_value("long", "key", ":", vec![run(Charset::Alpha, 1, None)]);
    long.stage = 1;
    let redactor = compile(vec![reveal, short, long]);
    let text = "fold\u{200b}me key:abcdef";
    let raw = scrub(&redactor, text);
    assert_eq!(raw, "fold\u{200b}me key:***bcdef");
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert_eq!(out, "*** key:***bcdef");
}

#[test]
fn folded_projection_preserves_multiple_raw_alternatives_across_rounds() {
    let specs = || {
        let mut reveal = literals("reveal", &["foldme"]);
        reveal.stage = 0;
        let mut short = context_value(
            "short",
            "key",
            ":",
            vec![Seg::Run {
                charset: Charset::Alpha,
                min: 1,
                max: Some(1),
                maximal: true,
                capture: false,
            }],
        );
        short.stage = 1;
        short.priority = 10;
        let mut long = context_value("long", "key", ":", vec![run(Charset::Alpha, 1, None)]);
        long.stage = 1;
        vec![
            reveal,
            short,
            long,
            rewrite("plant", 2, "seed", "key:ghijkl"),
        ]
    };
    let text = "fold\u{200b}me key:abcdef seed";

    for rounds in [1, 2] {
        let redactor = with_rounds(specs(), rounds);
        let raw_spans = redactor.find_spans(text, true).expect("raw spans run");
        let folded_spans = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded spans run");
        for raw in raw_spans {
            for position in raw.start..raw.end {
                assert!(
                    folded_spans
                        .iter()
                        .any(|folded| folded.start <= position && position < folded.end),
                    "raw span {raw:?} is uncovered at {position} with {rounds} rounds: \
                     {folded_spans:?}"
                );
            }
        }

        let out = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scrub runs");
        let expected = if rounds == 1 {
            "*** key:***bcdef key:ghijkl"
        } else {
            "*** key:***bcdef key:***hijkl"
        };
        assert_eq!(out, expected, "{rounds} rounds");
    }
}

#[test]
fn folded_projection_preserves_raw_coverage_with_three_alternative_ranks() {
    let mut divergent = 0usize;
    for full_priority in [-1, 0, 1] {
        for short_priority in [-1, 0, 1] {
            for wide_priority in [-1, 0, 1] {
                for rounds in [1, 2] {
                    let mut reveal = literals("reveal", &["foldme"]);
                    reveal.stage = 0;
                    let mut full =
                        context_value("full", "key", ":", vec![run(Charset::Alpha, 1, None)]);
                    full.stage = 1;
                    full.priority = full_priority;
                    let mut short = context_value(
                        "short",
                        "key",
                        ":",
                        vec![Seg::Run {
                            charset: Charset::Alpha,
                            min: 1,
                            max: Some(2),
                            maximal: true,
                            capture: false,
                        }],
                    );
                    short.stage = 1;
                    short.priority = short_priority;
                    let mut wide = context_value(
                        "wide",
                        "\u{200b}key",
                        ":",
                        vec![run(Charset::Alpha, 1, None)],
                    );
                    wide.stage = 1;
                    wide.priority = wide_priority;
                    let redactor = with_rounds(vec![reveal, full, short, wide], rounds);
                    let text = "fold\u{200b}me \u{200b}key:abcdef";
                    let unresolved = redactor.find_spans(text, false).expect("raw scan runs");
                    assert_eq!(
                        unresolved
                            .iter()
                            .filter(|span| {
                                matches!(span.rule.as_str(), "full" | "short" | "wide")
                            })
                            .count(),
                        3,
                        "all three raw alternatives must be present"
                    );
                    let raw = redactor.find_spans(text, true).expect("raw spans run");
                    let folded = redactor
                        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                        .expect("folded spans run");
                    divergent += usize::from(raw != folded);
                    for span in raw {
                        for position in span.start..span.end {
                            assert!(
                                folded
                                    .iter()
                                    .any(|item| { item.start <= position && position < item.end }),
                                "priorities {full_priority}/{short_priority}/{wide_priority}, \
                                 {rounds} rounds: raw span {span:?} is uncovered at {position}: \
                                 {folded:?}"
                            );
                        }
                    }
                }
            }
        }
    }
    assert!(divergent > 0, "the matrix must exercise folded divergence");
}

#[test]
fn folded_byte_identical_replacement_preserves_later_raw_coverage() {
    let specs = || {
        let mut oauth = builtin_rule("oauth", "log:oauth_tokens");
        oauth.stage = 0;
        let mut identity = literals("identity", &["pwd123"]);
        identity.stage = 1;
        identity.replace = Some(Replace::Literal("pwd123".to_owned()));
        vec![
            oauth,
            identity,
            staged_kv(
                "password_kv",
                &["password"],
                2,
                &[Anchor::Header, Anchor::Conninfo],
                true,
            ),
        ]
    };
    let text = "access_token: tok123\npassword: pwd123";
    for rounds in [1, 2] {
        let redactor = with_rounds(specs(), rounds);
        assert_eq!(scrub(&redactor, text), "access_token: ***\npassword: ***");

        let out = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scrub runs");

        assert_eq!(out, "access_token: ***");
        assert!(!out.contains("pwd123"));
        assert_eq!(
            redactor
                .scrub_folded(&out, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("rescan runs"),
            out
        );
        let spans = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded spans run");
        assert_eq!(
            spans
                .iter()
                .map(|span| (span.start, span.end, span.rule.as_str()))
                .collect::<Vec<_>>(),
            vec![
                (14, 30, "oauth"),
                (14, 37, "password_kv"),
                (31, 37, "identity")
            ],
            "{rounds} rounds"
        );
    }
}

#[test]
fn folded_multistage_unchanged_input_borrows_original() {
    let redactor = compile(vec![
        staged_kv(
            "token_kv",
            &["token"],
            0,
            &[Anchor::Query, Anchor::Conninfo],
            true,
        ),
        staged_kv(
            "password_kv",
            &["password"],
            1,
            &[Anchor::Query, Anchor::Conninfo],
            true,
        ),
    ]);
    let text = "status=200";
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert!(matches!(out, Cow::Borrowed(value) if value == text));
}

#[test]
fn folded_multistage_astral_spans_stay_exact() {
    let mut oauth = builtin_rule("oauth", "log:oauth_tokens");
    oauth.stage = 0;
    let redactor = compile(vec![
        oauth,
        staged_kv(
            "password_kv",
            &["password"],
            1,
            &[Anchor::Header, Anchor::Conninfo],
            true,
        ),
    ]);
    let text = "\u{1f510}access_token: tok123\npassword: pwd123";
    let out = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("folded scrub runs");
    assert!(!out.contains("pwd123"), "{out:?}");
    assert!(out.starts_with('\u{1f510}'));
    let spans = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("resolved spans run");
    let char_count = text.chars().count();
    assert!(spans.windows(2).all(|pair| pair[0].start <= pair[1].start));
    for span in &spans {
        assert!(span.start < span.end, "empty span: {span:?}");
        assert!(span.end <= char_count, "out of bounds: {span:?}");
    }
    assert_eq!(geometry(&spans), vec![(15, 31), (15, 38)]);
}

#[test]
fn window_splice_preserves_verbatim_frames_and_replacement_mapping() {
    let map = OriginMap::identity(10).splice_windows(&[WindowEdit {
        start: 3,
        end: 7,
        rep_len: 2,
    }]);
    assert_eq!(map.len, 8);
    assert_eq!(
        map.pieces
            .iter()
            .map(|piece| {
                (
                    piece.cur_start,
                    piece.cur_end,
                    piece.orig_start,
                    piece.orig_end,
                    piece.verbatim,
                )
            })
            .collect::<Vec<_>>(),
        vec![(0, 3, 0, 3, true), (3, 5, 3, 7, false), (5, 8, 7, 10, true),]
    );
    let mut cursor = 0usize;
    assert_eq!(map.map_span_with_verbatim(&mut cursor, 0, 3), (0, 3, true));
    assert_eq!(map.map_span_with_verbatim(&mut cursor, 3, 5), (3, 7, false));
    assert_eq!(map.map_span_with_verbatim(&mut cursor, 5, 8), (7, 10, true));

    let dropped = OriginMap::identity(6).splice_windows(&[
        WindowEdit {
            start: 0,
            end: 2,
            rep_len: 0,
        },
        WindowEdit {
            start: 3,
            end: 4,
            rep_len: 0,
        },
        WindowEdit {
            start: 5,
            end: 6,
            rep_len: 0,
        },
    ]);
    assert_eq!(dropped.len, 2);
    assert_eq!(
        dropped
            .pieces
            .iter()
            .map(|piece| (
                piece.cur_start,
                piece.cur_end,
                piece.orig_start,
                piece.orig_end,
                piece.verbatim,
            ))
            .collect::<Vec<_>>(),
        vec![
            (0, 0, 0, 2, false),
            (0, 1, 2, 3, true),
            (1, 1, 3, 4, false),
            (1, 2, 4, 5, true),
            (2, 2, 5, 6, false),
        ]
    );
    let mut cursor = 0usize;
    assert_eq!(
        dropped.map_span_with_verbatim(&mut cursor, 0, 1),
        (2, 3, true)
    );
    assert_eq!(
        dropped.map_span_with_verbatim(&mut cursor, 1, 2),
        (4, 5, true)
    );
}

#[test]
fn window_span_verbatim_checks_every_piece_through_eof() {
    let map = OriginMap::identity(15).splice_windows(&[WindowEdit {
        start: 5,
        end: 10,
        rep_len: 5,
    }]);
    let mut cursor = 0usize;

    assert_eq!(
        map.map_span_with_verbatim(&mut cursor, 0, 15),
        (0, 15, false)
    );
}

#[test]
fn window_splice_empty_captures_adjacent_to_drops_stay_non_inverting() {
    let map = OriginMap::identity(5).splice_windows(&[
        WindowEdit {
            start: 1,
            end: 2,
            rep_len: 0,
        },
        WindowEdit {
            start: 2,
            end: 2,
            rep_len: 3,
        },
        WindowEdit {
            start: 2,
            end: 4,
            rep_len: 0,
        },
    ]);
    assert_eq!(map.len, 5);
    let mut cur = 0usize;
    let mut previous_orig = 0usize;
    for piece in &map.pieces {
        assert_eq!(piece.cur_start, cur);
        assert!(piece.cur_end >= piece.cur_start);
        assert!(piece.orig_start <= piece.orig_end);
        assert!(piece.orig_start >= previous_orig);
        if piece.verbatim {
            assert_eq!(
                piece.cur_end - piece.cur_start,
                piece.orig_end - piece.orig_start
            );
        }
        cur = piece.cur_end;
        previous_orig = piece.orig_start;
    }
    assert_eq!(cur, map.len);
    assert!(map.pieces.len() <= 2 * 5 + 1);
    let mut cursor = OrigToCurCursor::new(&map);
    let mut last = (0usize, 0usize, true);
    for (start, end) in [(0, 1), (1, 2), (2, 3), (3, 4), (4, 5)] {
        let projected = cursor.project_span(start, end);
        assert!(projected.0 <= projected.1, "{projected:?}");
        assert!(projected.0 >= last.0);
        last = projected;
    }
    let spliced = map.splice_windows(&[WindowEdit {
        start: 2,
        end: 2,
        rep_len: 1,
    }]);
    assert_eq!(spliced.len, map.len + 1);
    assert!(spliced.pieces.len() <= 2 * 5 + 1);
}

#[test]
fn window_splice_resplicing_inside_a_replacement_coalesces_but_keeps_disjoint_ranges_separate() {
    let first = OriginMap::identity(12).splice_windows(&[WindowEdit {
        start: 2,
        end: 8,
        rep_len: 4,
    }]);
    let second = first.splice_windows(&[WindowEdit {
        start: 3,
        end: 4,
        rep_len: 2,
    }]);
    assert_eq!(second.len, 11);
    assert_eq!(
        second
            .pieces
            .iter()
            .map(|piece| (
                piece.cur_start,
                piece.cur_end,
                piece.orig_start,
                piece.orig_end,
                piece.verbatim,
            ))
            .collect::<Vec<_>>(),
        vec![
            (0, 2, 0, 2, true),
            (2, 7, 2, 8, false),
            (7, 11, 8, 12, true),
        ]
    );
    let adjacent = OriginMap::identity(6).splice_windows(&[
        WindowEdit {
            start: 2,
            end: 4,
            rep_len: 1,
        },
        WindowEdit {
            start: 4,
            end: 6,
            rep_len: 1,
        },
    ]);
    let non_verbatim: Vec<_> = adjacent
        .pieces
        .iter()
        .filter(|piece| !piece.verbatim)
        .map(|piece| {
            (
                piece.orig_start,
                piece.orig_end,
                piece.cur_start,
                piece.cur_end,
            )
        })
        .collect();
    assert_eq!(non_verbatim, vec![(2, 4, 2, 3), (4, 6, 3, 4)]);
}

#[test]
fn origin_to_current_cursor_projects_dense_and_repeated_spans() {
    let map = OriginMap::identity(20).splice_windows(&[WindowEdit {
        start: 0,
        end: 20,
        rep_len: 10,
    }]);
    let mut cursor = OrigToCurCursor::new(&map);
    for index in 0..20 {
        assert_eq!(cursor.project_span(index, index + 1), (0, 10, false));
        assert!(!cursor.has_verbatim_in(index, index + 1));
    }

    let map = OriginMap::identity(10).splice_windows(&[WindowEdit {
        start: 2,
        end: 4,
        rep_len: 0,
    }]);
    let mut cursor = OrigToCurCursor::new(&map);
    let first = cursor.project_span(4, 6);
    assert_eq!(first, (2, 4, true));
    let mut fresh = OrigToCurCursor::new(&map);
    assert_eq!(fresh.project_span(4, 6), first);
    assert_eq!(cursor.project_span(4, 6), first);
}

#[test]
fn whole_span_projection_preserves_raw_coverage() {
    fn check(redactor: &CompiledRedactor, text: &str, early: &str, later: &str) {
        let raw = redactor.find_spans(text, true).expect("raw spans run");
        let folded = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded spans run");
        for span in raw {
            for position in span.start..span.end {
                assert!(
                    folded
                        .iter()
                        .any(|f| f.start <= position && position < f.end),
                    "raw span {span:?} is uncovered at {position} in {text:?} \
                         for {early:?} then {later:?}; folded spans: {folded:?}"
                );
            }
        }
    }

    fn visit(
        redactor: &CompiledRedactor,
        text: &mut String,
        remaining: usize,
        early: &str,
        later: &str,
    ) {
        check(redactor, text, early, later);
        if remaining == 0 {
            return;
        }
        for scalar in ['a', 'b', '\u{200b}', '\n', '\t'] {
            text.push(scalar);
            visit(redactor, text, remaining - 1, early, later);
            text.pop();
        }
    }

    for (early, later) in [
        ("aa", "bb"),
        ("aab", "bb"),
        ("aa", "abab"),
        ("aba", "bab"),
        ("aaaa", "aab"),
        ("ab", "ba"),
    ] {
        let mut first = literals("early", &[early]);
        first.stage = 0;
        let mut second = literals("later", &[later]);
        second.stage = 1;
        let redactor = compile(vec![first, second]);
        visit(&redactor, &mut String::new(), 5, early, later);
    }
}

#[test]
fn whole_span_projection_preserves_raw_coverage_across_rounds() {
    fn check(redactor: &CompiledRedactor, text: &str) -> bool {
        let raw = redactor
            .find_spans(text, true)
            .unwrap_or_else(|error| panic!("raw spans failed on {text:?}: {error:?}"));
        let folded = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .unwrap_or_else(|error| panic!("folded spans failed on {text:?}: {error:?}"));
        let divergent = raw != folded;
        for span in raw {
            for position in span.start..span.end {
                assert!(
                    folded
                        .iter()
                        .any(|f| f.start <= position && position < f.end),
                    "raw span {span:?} is uncovered at {position} in {text:?}; \
                         folded spans: {folded:?}"
                );
            }
        }
        divergent
    }

    fn visit(redactor: &CompiledRedactor, text: &mut String, remaining: usize) -> usize {
        let mut divergent = usize::from(check(redactor, text));
        if remaining == 0 {
            return divergent;
        }
        for scalar in ['a', 'b', 'c', '\u{200b}', '\n'] {
            text.push(scalar);
            divergent += visit(redactor, text, remaining - 1);
            text.pop();
        }
        divergent
    }

    let mut consume = literals("consume", &["bb"]);
    consume.stage = 0;
    consume.replace = Some(Replace::Drop);
    let mut plant = literals("plant", &["aa"]);
    plant.stage = 1;
    plant.replace = Some(Replace::Literal("bb".to_owned()));
    let redactor = with_rounds(vec![consume, plant], 3);
    assert!(visit(&redactor, &mut String::new(), 4) > 0);

    let mut consume = literals("consume", &["cc"]);
    consume.stage = 0;
    consume.replace = Some(Replace::Drop);
    let mut middle = literals("middle", &["bb"]);
    middle.stage = 1;
    middle.replace = Some(Replace::Literal("cc".to_owned()));
    let mut seed = literals("seed", &["aa"]);
    seed.stage = 2;
    seed.replace = Some(Replace::Literal("bb".to_owned()));
    let redactor = with_rounds(vec![consume, middle, seed], 4);
    assert!(visit(&redactor, &mut String::new(), 4) > 0);
}

#[test]
fn single_round_folded_round_reports_fold_changed_when_bytes_differ() {
    let redactor = compile(vec![
        staged_kv(
            "token_kv",
            &["token"],
            0,
            &[Anchor::Header, Anchor::Conninfo],
            true,
        ),
        staged_kv(
            "password_kv",
            &["password"],
            1,
            &[Anchor::Header, Anchor::Conninfo],
            true,
        ),
    ]);
    let text = "token: tok123\npassword: pwd123";
    let fold_args = FoldArgs {
        mode: fold_impl::Mode::AsciiPrintable,
        fullstop: false,
        max_chars: None,
    };
    let fold = redactor.detach_prepared_fold(
        text,
        fold_args.apply(text, &[]).expect("initial fold succeeds"),
    );
    let mut ledger = RoundLedger::new::<false>(text.len());
    let mut shadow = RawShadow::Synchronized;

    let outcome = redactor
        .folded_round(
            text,
            fold,
            &[],
            RoundCaps::Initial,
            fold_args,
            &mut ledger,
            &mut shadow,
            false,
        )
        .expect("folded_round succeeds");

    assert_eq!(
        outcome.next.as_ref().map(|(out, _)| out.as_str()),
        Some("token: ***")
    );
    assert!(
        outcome.raw_changed,
        "diverged raw shadow changed bytes on stage 0/1"
    );
    assert!(
        outcome.fold_changed,
        "single-round splice_stage must report StageSplice.changed = true when bytes differ"
    );
    match shadow {
        RawShadow::Diverged { raw_text, .. } => {
            assert_eq!(raw_text, scrub(&redactor, text));
        }
        _ => panic!("expected diverged raw shadow on control-dropped multiline kv input"),
    }
}

#[test]
fn diverged_raw_shadow_matches_the_raw_lane_after_a_later_round() {
    let mut introduce = rewrite("introduce", 0, "seed", "sk-a\tpw-12345");
    introduce.stage = 0;
    let mut fold_only = prefix("fold_only", &["sk-"], 4);
    fold_only.stage = 0;
    let mut raw_only = prefix("raw_only", &["pw-"], 4);
    raw_only.stage = 0;
    let redactor = with_rounds(vec![introduce, fold_only, raw_only], 2);
    let text = "seed";
    let fold_args = FoldArgs {
        mode: fold_impl::Mode::AsciiPrintable,
        fullstop: false,
        max_chars: None,
    };
    let fold = redactor.detach_prepared_fold(
        text,
        fold_args.apply(text, &[]).expect("initial fold succeeds"),
    );
    let mut ledger = RoundLedger::new::<false>(text.len());
    let mut shadow = RawShadow::Synchronized;
    let outcome = redactor
        .folded_round(
            text,
            fold,
            &[],
            RoundCaps::Initial,
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round 0 succeeds");
    assert!(matches!(shadow, RawShadow::Synchronized));
    let (current, mask) = outcome.next.expect("round 0 splices");
    assert_eq!(current, "sk-a\tpw-12345");

    let ceiling = GrowthCeiling::new(text.len(), current.len()).expect("ceiling");
    let fold = redactor.detach_prepared_fold(
        &current,
        fold_args.apply(&current, &mask).expect("refold succeeds"),
    );
    let outcome = redactor
        .folded_round(
            &current,
            fold,
            &mask,
            RoundCaps::Later(&ceiling),
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round 1 succeeds");
    assert!(outcome.fold_changed && outcome.raw_changed);
    let RawShadow::Diverged { raw_text, .. } = &shadow else {
        panic!("round 1 must diverge on the folded-only and raw-only matches");
    };
    assert_eq!(
        raw_text,
        &scrub(&redactor, text),
        "the diverged raw shadow must match the raw lane after the same round"
    );
    assert_eq!(outcome.next.expect("round 1 splices").0, "***");

    let raw = redactor.find_spans(text, true).expect("raw spans run");
    let folded = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("folded spans run");
    for span in raw {
        for position in span.start..span.end {
            assert!(
                folded
                    .iter()
                    .any(|item| item.start <= position && position < item.end),
                "folded coverage must cover raw span {span:?} at {position}"
            );
        }
    }
}

#[test]
fn folded_pipeline_converges_a_diverged_raw_shadow_when_the_raw_lane_stops() {
    let mut introduce = rewrite("introduce", 0, "seed", "sk-a\tabcd");
    introduce.stage = 0;
    let mut fold_only = prefix("fold_only", &["sk-"], 4);
    fold_only.stage = 0;
    let redactor = with_rounds(vec![introduce, fold_only], 2);
    let text = "seed";
    let fold_args = FoldArgs {
        mode: fold_impl::Mode::AsciiPrintable,
        fullstop: false,
        max_chars: None,
    };
    let fold = redactor.detach_prepared_fold(
        text,
        fold_args.apply(text, &[]).expect("initial fold succeeds"),
    );
    let mut ledger = RoundLedger::new::<false>(text.len());
    let mut shadow = RawShadow::Synchronized;
    let outcome = redactor
        .folded_round(
            text,
            fold,
            &[],
            RoundCaps::Initial,
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round 0 succeeds");
    assert!(matches!(shadow, RawShadow::Synchronized));
    let (current, mask) = outcome.next.expect("round 0 splices");
    assert_eq!(current, "sk-a\tabcd");

    let ceiling = GrowthCeiling::new(text.len(), current.len()).expect("ceiling");
    let fold = redactor.detach_prepared_fold(
        &current,
        fold_args.apply(&current, &mask).expect("refold succeeds"),
    );
    let outcome = redactor
        .folded_round(
            &current,
            fold,
            &mask,
            RoundCaps::Later(&ceiling),
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round 1 succeeds");
    assert!(outcome.fold_changed);
    assert!(!outcome.raw_changed, "the raw lane has no round-1 match");
    assert!(matches!(shadow, RawShadow::Diverged { .. }));
    if !outcome.raw_changed {
        shadow = RawShadow::Converged;
    }
    assert!(matches!(shadow, RawShadow::Converged));

    let current = outcome.next.expect("round 1 splices").0;
    assert_eq!(current, "***");
    let ceiling = GrowthCeiling::new(text.len(), current.len()).expect("ceiling");
    let fold = redactor.detach_prepared_fold(
        &current,
        fold_args.apply(&current, &[]).expect("refold succeeds"),
    );
    let outcome = redactor
        .folded_round(
            &current,
            fold,
            &mask,
            RoundCaps::Later(&ceiling),
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round 2 succeeds");
    assert!(matches!(shadow, RawShadow::Converged));
    assert!(!outcome.fold_changed && !outcome.raw_changed);

    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scrub runs")
            .as_ref(),
        "***"
    );
    assert_eq!(scrub(&redactor, text), "sk-a\tabcd");
}

#[test]
fn diverged_raw_shadow_growth_refusal_matches_the_raw_lane() {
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
    let text = "tok-123\tP";
    assert_template_growth_refusal_before_render(&redactor, text);
    let raw = redactor.scrub(text).expect_err("raw lane refuses");
    let folded = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("diverged raw shadow refuses");
    assert_eq!(raw.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(folded.message(), raw.message());
}

#[test]
fn diverged_shadow_projection_preserves_cross_lane_allowlist_exemption() {
    let jwt = "eyJabcdefghij.eyJabcdefghij.abcdefghij";
    let jwt2 = "eyJklmnopqrst.eyJklmnopqrst.klmnopqrst";
    // The zero-width space hides "Authorization:" from the raw lane; folding
    // removes it so the folded lane sees the header and exempts the list
    // element whose `CustomScheme ` prefix is allowlisted.
    let text = format!("sk-a\tbcde\nAuthori\u{200b}zation: CustomScheme {jwt}, secret-b");
    let expected = format!("***\nAuthori\u{200b}zation: CustomScheme {jwt}, ***");

    let make_log = |stage: u8| {
        let mut log_all = builtin_rule("all", "log:all");
        log_all.stage = stage;
        log_all.allow_prefixes = vec!["CustomScheme ".to_owned()];
        log_all
    };

    // Baseline without stage-0 divergence preserves the allowlisted JWT.
    let single = compile(vec![make_log(0)]);
    let single_out = single
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("single-stage scan runs");
    assert_eq!(
        single_out,
        format!("sk-a\tbcde\nAuthori\u{200b}zation: CustomScheme {jwt}, ***")
    );

    // Same-stage and diverged multi-stage scans must agree on the allowlisted
    // element across both single-round and multi-round execution.
    let same_stage = compile(vec![prefix("sk", &["sk-"], 4), make_log(0)]);
    let same_stage_out = same_stage
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("same-stage scan runs");
    assert_eq!(same_stage_out, expected);

    for max_rounds in [1, 2] {
        let staged = with_rounds(vec![prefix("sk", &["sk-"], 4), make_log(1)], max_rounds);
        let staged_out = staged
            .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("staged scan runs");
        assert_eq!(
            staged_out, expected,
            "diverged projection must preserve the allowlisted element (max_rounds={max_rounds})"
        );

        // A non-exempt sibling JWT in the same header must still be redacted.
        let sibling_text = format!("sk-a\tbcde\nAuthori\u{200b}zation: CustomScheme {jwt}, {jwt2}");
        let sibling_out = staged
            .scrub_folded(&sibling_text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("sibling scan runs");
        assert!(
            sibling_out.contains(jwt),
            "exempt jwt lost: {sibling_out:?}"
        );
        assert!(
            !sibling_out.contains(jwt2),
            "non-exempt sibling jwt leaked: {sibling_out:?}"
        );
        assert_eq!(sibling_out, expected);
    }
}

#[test]
fn folded_max_chars_does_not_refold_after_last_populated_stage() {
    let expanded = "X".repeat(63);
    let make_expanding = |stage: u8| {
        let mut spec = prefix("sk", &["sk-"], 4);
        spec.stage = stage;
        spec.replace = Some(Replace::Literal(expanded.clone()));
        spec
    };

    // Single-rule redactors at every stage index behave identically because
    // no later stage needs a refold of the final output.
    for stage in 0..=3u8 {
        let redactor = compile(vec![make_expanding(stage)]);
        let out = redactor
            .scrub_folded("sk-aaaa", fold_impl::Mode::AsciiPrintable, false, Some(31))
            .expect("last populated stage must not refold into max_chars");
        assert_eq!(out, expanded, "stage {stage} output mismatch");
    }

    // Two-stage redactors with the final expanding rule at stage 1 vs stage 3
    // must likewise agree.
    for final_stage in [1u8, 3u8] {
        let mut earlier = prefix("tok", &["tok-"], 4);
        earlier.stage = 0;
        let redactor = compile(vec![earlier, make_expanding(final_stage)]);
        let out = redactor
            .scrub_folded("sk-aaaa", fold_impl::Mode::AsciiPrintable, false, Some(31))
            .expect("final populated stage must not refold into max_chars");
        assert_eq!(out, expanded, "final stage {final_stage} output mismatch");
    }

    // Adding a later populated stage requires refolding the intermediate text,
    // so max_chars must still refuse.
    let mut later = prefix("tok", &["tok-"], 4);
    later.stage = 2;
    let with_later = compile(vec![make_expanding(1), later]);
    let err = with_later
        .scrub_folded("sk-aaaa", fold_impl::Mode::AsciiPrintable, false, Some(31))
        .expect_err("later populated stage must refold and enforce max_chars");
    assert_eq!(err.kind(), RedactorErrorKind::CharLimitExceeded);

    // Multi-round scans must refold for the next round regardless of whether
    // the last populated rule is in stage 1 or stage 3.
    for final_stage in [1u8, 3u8] {
        let multi_round = with_rounds(vec![make_expanding(final_stage)], 2);
        let err = multi_round
            .scrub_folded("sk-aaaa", fold_impl::Mode::AsciiPrintable, false, Some(31))
            .expect_err("multi-round scan must refold for round 2");
        assert_eq!(err.kind(), RedactorErrorKind::CharLimitExceeded);
    }
}

#[test]
fn folded_round_reuses_fold_on_raw_only_round_and_defers_last_stage_refold() {
    // Stage 0 diverges on `sk-a\t1234` (folded matches `sk-a1234`, raw does
    // not). On round 1, raw rewrites `seed1` -> `seed2` while the folded text
    // is unchanged; on round 2, raw rewrites `seed2` -> `***` and projects
    // nothing new because `sk-a1234` already replaced the whole input, OR on
    // a separate line projects the final edit.
    let mut fold_hit = prefix("sk", &["sk-"], 4);
    fold_hit.stage = 0;
    let redactor = with_rounds(
        vec![
            fold_hit,
            rewrite("step1", 1, "sk-a\t1234", "raw-mid"),
            rewrite("step2", 1, "raw-mid", "raw-done"),
        ],
        3,
    );
    let text = "sk-a\t1234";
    let fold_args = FoldArgs {
        mode: fold_impl::Mode::AsciiPrintable,
        fullstop: false,
        max_chars: None,
    };
    let initial_fold = redactor.detach_prepared_fold(
        text,
        fold_args.apply(text, &[]).expect("initial fold succeeds"),
    );
    let mut ledger = RoundLedger::new::<false>(text.len());
    let mut shadow = RawShadow::Synchronized;

    // Round 0: stage 0 splices `sk-a\t1234` -> `***` and refolds for stage 1;
    // stage 1 does not splice the folded text (`***`), so the stage-0 refold
    // remains valid for round 1.
    let round0 = redactor
        .folded_round(
            text,
            initial_fold,
            &[],
            RoundCaps::Initial,
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round 0 succeeds");
    assert!(round0.fold_changed);
    assert!(round0.raw_changed);
    let (current, mask) = round0.next.expect("round 0 splices");
    assert_eq!(current, "***");
    let RoundFold::Ready(fold_for_round1) = round0.fold else {
        panic!("quiet trailing stage must hand back its already-prepared fold");
    };
    if let RawShadow::Diverged {
        raw_text,
        raw_ceiling,
        ..
    } = &mut shadow
    {
        *raw_ceiling = Some(GrowthCeiling::new(text.len(), raw_text.len()).expect("raw ceiling"));
    }

    // Round 1: folded output `***` is unchanged, while raw advances
    // `raw-mid` -> `raw-done`. `folded_round` must hand back `RoundFold::Ready`
    // so the driver does not refold unchanged bytes.
    let ceiling = GrowthCeiling::new(text.len(), current.len()).expect("ceiling");
    let round1 = redactor
        .folded_round(
            &current,
            fold_for_round1,
            &mask,
            RoundCaps::Later(&ceiling),
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round 1 succeeds");
    assert!(round1.next.is_none());
    assert!(!round1.fold_changed);
    assert!(round1.raw_changed);
    assert!(matches!(round1.fold, RoundFold::Ready(_)));

    // Contrast with a splice in the last populated stage: `folded_round` must
    // defer refolding and return `RoundFold::NeedsRefold`.
    let last_stage_only = compile(vec![prefix("sk", &["sk-"], 4)]);
    let fold0 = last_stage_only.detach_prepared_fold(
        text,
        fold_args.apply(text, &[]).expect("initial fold succeeds"),
    );
    let mut single_ledger = RoundLedger::new::<false>(text.len());
    let mut disabled = RawShadow::Disabled;
    let single_outcome = last_stage_only
        .folded_round(
            text,
            fold0,
            &[],
            RoundCaps::Initial,
            fold_args,
            &mut single_ledger,
            &mut disabled,
            false,
        )
        .expect("single-stage round succeeds");
    assert!(matches!(single_outcome.fold, RoundFold::NeedsRefold));

    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("multi-round scrub converges"),
        "***"
    );
}

#[test]
#[cfg(feature = "fold")]
fn folded_only_strict_auth_frames_do_not_suppress_raw_companions_in_divergence() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let mut late = prefix("late", &["zzz-"], 4);
    late.stage = 1;
    let redactor = with_rounds(
        vec![
            builtin_rule("strict", "log:auth_headers_strict"),
            builtin_rule("companion", "log:auth_headers"),
            late,
        ],
        2,
    );
    let text = "Authori\u{200b}zation: Bearer abcdef1234567890";
    let folded_want = "Authori\u{200b}zation: Bearer ***";
    assert_eq!(
        redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scrub runs"),
        folded_want
    );
    assert_eq!(scrub(&redactor, text), folded_want);
    assert_eq!(
        redactor
            .find_spans_folded(text, mode, true, None, true)
            .expect("folded spans run"),
        vec![SpanInfo {
            start: 23,
            end: 39,
            rule: "strict".to_owned(),
            label: "strict".to_owned(),
        }]
    );
    assert_eq!(
        redactor.find_spans(text, true).expect("raw spans run"),
        vec![SpanInfo {
            start: 23,
            end: 39,
            rule: "companion".to_owned(),
            label: "companion".to_owned(),
        }]
    );

    // The raw-lane divergence snapshot must keep the raw companion splice even
    // though the folded lane's strict frame covers it.
    let fold_args = FoldArgs {
        mode,
        fullstop: true,
        max_chars: None,
    };
    let fold = redactor.detach_prepared_fold(
        text,
        fold_args.apply(text, &[]).expect("initial fold succeeds"),
    );
    let mut ledger = RoundLedger::new::<false>(text.len());
    let mut shadow = RawShadow::Synchronized;
    let outcome = redactor
        .folded_round(
            text,
            fold,
            &[],
            RoundCaps::Initial,
            fold_args,
            &mut ledger,
            &mut shadow,
            true,
        )
        .expect("round succeeds");
    assert_eq!(outcome.next.expect("round splices").0, folded_want);
    let RawShadow::Diverged { raw_text, .. } = &shadow else {
        panic!("the strict and companion winners must diverge");
    };
    assert_eq!(raw_text, folded_want);
}

#[test]
#[cfg(feature = "fold")]
fn folded_divergence_keeps_deferred_api_key_claims() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let make_redactor = |max_rounds| {
        let mut keys = builtin_rule("keys", "log:api_key_headers");
        keys.allow_prefixes = vec!["sk-".to_owned()];
        keys.replace = Some(Replace::Literal("REDACTED".to_owned()));
        keys.stage = 0;
        let mut query = builtin_rule("query", "log:uri_query_creds_extended");
        query.stage = 1;
        with_rounds(vec![keys, query], max_rounds)
    };
    let owned = "GET https://x?api_key=other\u{200b}";
    let owned_want = "GET https://x?api_key=REDACTED";
    let owned_spans = vec![SpanInfo {
        start: 22,
        end: 28,
        rule: "keys".to_owned(),
        label: "keys".to_owned(),
    }];
    for max_rounds in [1, 2] {
        let redactor = make_redactor(max_rounds);
        assert_eq!(
            redactor
                .scrub_folded(owned, mode, false, None)
                .expect("folded scrub runs"),
            owned_want
        );
        assert_eq!(scrub(&redactor, owned), owned_want);
        assert_eq!(
            redactor
                .find_spans_folded(owned, mode, false, None, true)
                .expect("folded spans run"),
            owned_spans
        );
        assert_eq!(
            redactor.find_spans(owned, true).expect("raw spans run"),
            owned_spans
        );
        assert_eq!(
            redactor
                .scrub_folded(owned_want, mode, false, None)
                .expect("fixed-point folded scrub runs"),
            owned_want,
            "the owner's replacement must not be re-masked (max_rounds={max_rounds})"
        );
    }

    let redactor = make_redactor(2);
    let folded_only = "GET https://x?api_\u{200b}key=sk-OWNED";
    assert_eq!(
        redactor
            .scrub_folded(folded_only, mode, false, None)
            .expect("folded scrub runs"),
        "GET https://x?api_\u{200b}key=***"
    );
    assert_eq!(scrub(&redactor, folded_only), folded_only);
    assert_eq!(
        redactor
            .find_spans_folded(folded_only, mode, false, None, true)
            .expect("folded spans run"),
        vec![SpanInfo {
            start: 23,
            end: 31,
            rule: "query".to_owned(),
            label: "query".to_owned(),
        }]
    );
    assert!(
        redactor
            .find_spans(folded_only, true)
            .expect("raw spans run")
            .is_empty()
    );
}

#[test]
fn folded_anchor_reconciliation_stays_separate_from_raw_containment_in_divergence() {
    let mode = fold_impl::Mode::AsciiPrintable;
    let mut auth = builtin_rule("auth", "log:auth_headers");
    auth.stage = 0;
    let mut keys = builtin_rule("keys", "log:api_key_headers");
    keys.stage = 1;
    let redactor = with_rounds(vec![auth, keys], 2);
    let text = "Authorization: Bearer x-api-\u{200b}key: secret123";
    let folded_want = "Authorization: Bearer *** ***";
    assert_eq!(
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scrub runs"),
        folded_want
    );
    assert_eq!(
        scrub(&redactor, text),
        "Authorization: Bearer *** secret123"
    );
    assert_eq!(
        redactor
            .find_spans_folded(text, mode, false, None, true)
            .expect("folded spans run"),
        vec![
            SpanInfo {
                start: 22,
                end: 33,
                rule: "auth".to_owned(),
                label: "auth".to_owned(),
            },
            SpanInfo {
                start: 34,
                end: 43,
                rule: "keys".to_owned(),
                label: "keys".to_owned(),
            },
        ]
    );
    assert_eq!(
        redactor.find_spans(text, true).expect("raw spans run"),
        vec![SpanInfo {
            start: 22,
            end: 33,
            rule: "auth".to_owned(),
            label: "auth".to_owned(),
        }]
    );
    assert_eq!(
        redactor
            .scrub_folded(folded_want, mode, false, None)
            .expect("fixed-point folded scrub runs"),
        folded_want
    );
}

#[test]
fn folded_divergence_preserves_lane_divergent_allowlist_exemptions() {
    let jwt = "eyJabcdefghij.eyJabcdefghij.abcdefghij";
    let jwt2 = "eyJklmnopqrst.eyJklmnopqrst.klmnopqrst";
    let mode = fold_impl::Mode::AsciiPrintable;
    let make_redactor = |max_rounds| {
        let mut sk = prefix("sk", &["sk-"], 4);
        sk.stage = 0;
        let mut all = builtin_rule("all", "log:all");
        all.stage = 1;
        all.allow_prefixes = vec!["CustomScheme ".to_owned()];
        with_rounds(vec![sk, all], max_rounds)
    };
    let text = format!("sk-a\tbcde\nAuthori\u{200b}zation: CustomScheme {jwt}, secret-b");
    let expected = format!("***\nAuthori\u{200b}zation: CustomScheme {jwt}, ***");
    let raw_want = "sk-a\tbcde\nAuthori\u{200b}zation: CustomScheme ***, secret-b";
    for max_rounds in [1, 2] {
        let redactor = make_redactor(max_rounds);
        assert_eq!(
            redactor
                .scrub_folded(&text, mode, false, None)
                .expect("folded scrub runs"),
            expected,
            "max_rounds={max_rounds}"
        );
        assert_eq!(scrub(&redactor, &text), raw_want);
        assert_eq!(
            redactor
                .find_spans_folded(&text, mode, false, None, true)
                .expect("folded spans run"),
            vec![
                SpanInfo {
                    start: 0,
                    end: 9,
                    rule: "sk".to_owned(),
                    label: "sk".to_owned(),
                },
                SpanInfo {
                    start: 79,
                    end: 87,
                    rule: "all".to_owned(),
                    label: "all".to_owned(),
                },
            ],
            "max_rounds={max_rounds}"
        );
        assert_eq!(
            redactor.find_spans(&text, true).expect("raw spans run"),
            vec![SpanInfo {
                start: 39,
                end: 77,
                rule: "all".to_owned(),
                label: "all".to_owned(),
            }]
        );
        let sibling = format!("sk-a\tbcde\nAuthori\u{200b}zation: CustomScheme {jwt}, {jwt2}");
        let sibling_out = redactor
            .scrub_folded(&sibling, mode, false, None)
            .expect("sibling folded scrub runs");
        assert!(sibling_out.contains(jwt));
        assert!(!sibling_out.contains(jwt2));
        assert_eq!(sibling_out, expected);
    }
}
