use super::*;

// --- url rules ----------------------------------------------------------

#[test]
fn a_url_rule_redacts_each_whole_token_across_every_scan_path() {
    let redactor = compile(vec![url_rule("link", &["http", "https"], &[])]);
    let text = "GET https://example.com/a?b=1#c then http://other.test/x";
    assert_eq!(scrub(&redactor, text), "GET *** then ***");

    let spans = redactor.find_spans(text, true).expect("runs");
    assert_eq!(spans.len(), 2);
    assert_eq!(
        spans
            .iter()
            .map(|span| (&text[span.start..span.end], span.label.as_str()))
            .collect::<Vec<_>>(),
        [
            ("https://example.com/a?b=1#c", "link"),
            ("http://other.test/x", "link")
        ]
    );
    // The unresolved span report is the same two candidates.
    assert_eq!(
        redactor
            .find_spans(text, false)
            .expect("runs")
            .iter()
            .map(|span| span.start)
            .collect::<Vec<_>>(),
        spans.iter().map(|span| span.start).collect::<Vec<_>>()
    );

    let report = redactor.scrub_report(text).expect("runs");
    assert_eq!(report.text, scrub(&redactor, text));
    assert_eq!(report.counts, [("link".to_owned(), 2)]);
    assert_eq!(report.spans.len(), 2);

    assert!(redactor.contains(text).expect("runs"));
    assert_eq!(redactor.matched_labels(text).expect("runs"), ["link"]);
    assert!(!redactor.contains("nothing to see").expect("runs"));
}

#[test]
fn a_url_rule_redacts_credentialed_urls_whole() {
    let redactor = compile(vec![url_rule("link", &["https"], &[])]);
    let text = "https://admin:hunter2@docs.example.com/path";
    assert_eq!(scrub(&redactor, text), "***");
}

#[test]
fn url_host_exemptions_skip_only_the_named_hosts() {
    let redactor = compile(vec![url_rule(
        "link",
        &["https"],
        &["docs.example.com", "*.internal.test", "[2001:db8::1]"],
    )]);
    // Exempt hosts stay in the clear, whole token and all.
    for kept in [
        "see https://docs.example.com/a?b=1 now",
        "see https://docs.example.com/redirect?u=https://evil.test/x now",
        "see https://DOCS.Example.com./ now",
        "see https://a.internal.test/x now",
        "see https://a.b.internal.test/x now",
        "see https://[2001:db8::1]:8443/x now",
    ] {
        assert_eq!(scrub(&redactor, kept), kept, "{kept:?}");
        assert!(!redactor.contains(kept).expect("runs"), "{kept:?}");
    }
    // A bare wildcard domain, a suffix spoof, and an unlisted host are
    // not exempt.
    for redacted in [
        "see https://internal.test/x now",
        "see https://docs.example.com.evil.com/x now",
        "see https://evil-docs.example.com/x now",
        "see https://docs.example.com@evil.test/x now",
    ] {
        assert_eq!(scrub(&redactor, redacted), "see *** now", "{redacted:?}");
    }
}

#[test]
fn url_host_exemptions_refuse_percent_encoded_authorities() {
    let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
    for (text, expected) in [
        ("https://docs.example.com%2eevil.test/x", "***"),
        ("https://docs.example.com.%2eevil.test/x", "***"),
        ("https://docs.example.com:80%2fevil.test/x", "***"),
        (
            "https://docs.example.com:8080%2f/path?token=SECRET123",
            "***",
        ),
        ("https://docs.example.com:8080O?token=SECRET123", "***"),
        ("https://docs.example.com|x?token=SECRET123", "***"),
        ("https://a%61.com|x?token=SECRET123", "***"),
        ("https://docs.example.com:/path?token=SECRET123", "***"),
    ] {
        assert_eq!(scrub(&redactor, text), expected, "{text:?}");
        assert!(redactor.contains(text).expect("runs"), "{text:?}");
    }
    let path_percent = "https://docs.example.com/a%ZZ?q=%#%";
    assert_eq!(scrub(&redactor, path_percent), path_percent);
    assert!(!redactor.contains(path_percent).expect("runs"));
}

#[test]
fn url_host_exemptions_refuse_a_non_ascii_authority_prefix() {
    let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
    for (text, expected) in [
        (
            "https://docs.example.com\u{200b}.evil.test/secret",
            "***\u{200b}.evil.test/secret",
        ),
        (
            "https://docs.example.com.\u{200b}.evil.test/secret",
            "***.\u{200b}.evil.test/secret",
        ),
    ] {
        assert_eq!(scrub(&redactor, text), expected, "{text:?}");
        assert!(redactor.contains(text).expect("runs"), "{text:?}");
    }

    // Non-ASCII path text is outside the authority and does not change an
    // honest host exemption.
    let honest = "https://docs.example.com/café";
    assert_eq!(scrub(&redactor, honest), honest);
    assert!(!redactor.contains(honest).expect("runs"));
}

#[test]
fn url_host_exemptions_never_cover_userinfo() {
    let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
    // The host is exempt, but the credentials beside it are not, so the
    // whole token is redacted.
    for text in [
        "https://admin:hunter2@docs.example.com/",
        "https://token@docs.example.com/",
    ] {
        assert_eq!(scrub(&redactor, text), "***", "{text:?}");
    }
    assert_eq!(
        scrub(&redactor, "https://docs.example.com/"),
        "https://docs.example.com/"
    );
}

#[test]
fn url_host_exemptions_read_the_original_lane_in_a_folded_scan() {
    const MODE: fold_impl::Mode = fold_impl::Mode::AsciiPrintable;
    // The fold joins an invisible scalar and reveals the allowlisted
    // host; the exemption is judged on the original text, where the host
    // is not the one the operator named, so the URL is still redacted.
    let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
    let spoofed = "https://docs.exa\u{200b}mple.com/secret";
    assert_eq!(
        redactor
            .scrub_folded(spoofed, MODE, false, None)
            .expect("runs"),
        "***"
    );
    assert!(
        redactor
            .contains_folded(spoofed, MODE, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .matched_labels_folded(spoofed, MODE, false, None)
            .expect("runs"),
        ["link"]
    );
    let spans = redactor
        .find_spans_folded(spoofed, MODE, false, None, true)
        .expect("runs");
    assert_eq!(
        geometry(&spans),
        [(0, spoofed.chars().count())],
        "the report covers the whole original token"
    );
    let unresolved = redactor
        .find_spans_folded(spoofed, MODE, false, None, false)
        .expect("runs");
    assert_eq!(
        geometry(&unresolved),
        [
            (0, spoofed.chars().count()),
            (0, "https://docs.exa".chars().count()),
        ],
        "unresolved reporting keeps the folded token and the raw prefix"
    );
    // An allowlisted prefix must not exempt a different folded host. The
    // original parse stops at the invisible scalar, before `.evil.com`,
    // so it does not describe the whole projected candidate.
    let suffix_spoof = "https://docs.example.com\u{200b}.evil.com/secret";
    assert_eq!(
        redactor
            .scrub_folded(suffix_spoof, MODE, false, None)
            .expect("runs"),
        "***"
    );
    assert!(
        redactor
            .contains_folded(suffix_spoof, MODE, false, None)
            .expect("runs")
    );
    // The same fold leaves an honest exempt URL alone.
    let honest = "https://docs.example.com/secret";
    assert_eq!(
        redactor
            .scrub_folded(honest, MODE, false, None)
            .expect("runs"),
        honest
    );
    assert!(
        redactor
            .matched_labels_folded(honest, MODE, false, None)
            .expect("runs")
            .is_empty()
    );
}

#[test]
fn folded_only_url_matches_do_not_exempt_an_unparsable_original() {
    const MODE: fold_impl::Mode = fold_impl::Mode::AsciiPrintable;
    let redactor = compile(vec![url_rule("link", &["https"], &["docs.example.com"])]);
    // The fold removes the invisible scalar and reveals an allowlisted
    // URL. The original does not parse as that URL, so detection must fail
    // closed rather than exempting it or projecting without offsets.
    let spoofed = "h\u{200b}ttps://docs.example.com/secret";
    assert!(
        redactor
            .contains_folded(spoofed, MODE, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .matched_labels_folded(spoofed, MODE, false, None)
            .expect("runs"),
        ["link"]
    );
    assert_eq!(
        redactor
            .scrub_folded(spoofed, MODE, false, None)
            .expect("runs"),
        "***"
    );
}

#[test]
fn url_allow_exact_still_exempts_a_whole_credentialed_token() {
    // `allow_hosts` refuses userinfo by design; the reviewed spelling for
    // one exact credentialed URL stays `allow_exact`.
    let mut spec = url_rule("link", &["https"], &["docs.example.com"]);
    spec.allow_exact = vec!["https://admin:hunter2@docs.example.com/".to_owned()];
    let redactor = compile(vec![spec]);
    let text = "https://admin:hunter2@docs.example.com/";
    assert_eq!(scrub(&redactor, text), text);
    assert!(!redactor.contains(text).expect("runs"));
}

#[test]
fn url_rules_define_no_capture_and_refuse_a_validator() {
    let mut masked = url_rule("link", &["https"], &[]);
    masked.replace = Some(Replace::MaskCapture("***".to_owned()));
    assert!(refuses(vec![masked]).contains("mask_capture"));

    let mut validated = url_rule("link", &["https"], &[]);
    validated.validator = Some(Validator::Ipv4);
    let error = CompiledRedactor::compile(vec![validated], None, None)
        .err()
        .expect("a url rule refuses a validator");
    assert_eq!(error.kind(), RedactorErrorKind::Refused);
    assert!(
        error
            .message()
            .contains("validator is not allowed on a url rule")
    );
}

#[test]
fn url_rules_refuse_an_invalid_scheme_or_host_in_the_rule_context() {
    assert!(refuses(vec![url_rule("link", &[], &[])]).contains("rule link: schemes"));
    assert!(
        refuses(vec![url_rule(
            "link",
            &["https"],
            &["https://docs.example.com"]
        )])
        .contains("rule link: allow_hosts entry")
    );
}

#[test]
fn url_specs_are_charged_against_the_redactor_budget() {
    // The scanner's own byte charge reaches the redactor's budget: one
    // entry that fills the whole budget leaves nothing for the rule.
    let long = "a".repeat(MAX_SPEC_BYTES);
    assert!(refuses(vec![url_rule("link", &["https"], &[long.as_str()])]).contains("budget"));
}

#[test]
fn a_url_rule_converges_across_rounds() {
    // Stage 1 spells a URL and stage 0 redacts URLs, so the pair needs a
    // second pass to reach the fixed point.
    fn specs() -> Vec<RuleSpec> {
        let mut drop = url_rule("link", &["http", "https"], &[]);
        drop.stage = 0;
        drop.replace = Some(Replace::Drop);
        let mut spell = literals("origin", &["PLACEHOLDER"]);
        spell.stage = 1;
        spell.replace = Some(Replace::Literal("http://b.test".to_owned()));
        vec![drop, spell]
    }

    assert_eq!(
        scrub(&with_rounds(specs(), 1), "PLACEHOLDER"),
        "http://b.test",
        "one round sees the origin, not the URL it spells"
    );
    assert_eq!(scrub(&with_rounds(specs(), 2), "PLACEHOLDER"), "");
}

#[test]
fn a_self_idempotent_url_replacement_charges_one_span_across_rounds() {
    // Round 1 matches the URL the rule itself wrote; the replacement is
    // byte-identical, so the round records nothing and charges no second
    // `max_spans`.
    let mut spec = url_rule("link", &["https"], &[]);
    spec.replace = Some(Replace::Literal("https://masked.test".to_owned()));
    let options = CompiledRedactorOptions {
        max_rounds: 2,
        max_spans: Some(1),
        ..CompiledRedactorOptions::default()
    };
    let redactor = CompiledRedactor::compile_with_options(vec![spec], options).expect("compiles");
    let text = "https://secret.test/path";
    assert_eq!(scrub(&redactor, text), "https://masked.test");

    let report = redactor.scrub_report(text).expect("runs");
    assert_eq!(report.text, "https://masked.test");
    assert_eq!(report.counts, [("link".to_owned(), 1)]);
    assert_eq!(report.spans.len(), 1);
    assert_eq!(redactor.find_spans(text, true).expect("runs").len(), 1);
}
