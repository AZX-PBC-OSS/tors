use super::*;

#[test]
fn the_input_limit_sibling_bounds_the_identity_lane_and_answers_owned() {
    let text = "a://u:pw@h";
    let policy = LimitPolicy::Redact("***".to_owned());
    // Unbounded is the existing function, bit for bit.
    assert_eq!(
        scrub_log_text_with_limit(text, RuleSet::DEFAULT, None, &LimitPolicy::Throw)
            .expect("unbounded"),
        scrub_log_text(text, RuleSet::DEFAULT)
    );
    // The cap is enforced before the chain, so the identity lane (an empty
    // selection) refuses rather than echoing the text back.
    let error = scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(4), &LimitPolicy::Throw)
        .expect_err("over the cap");
    assert_eq!(
        error.kind(),
        crate::redactor_error::RedactorErrorKind::InputLimitExceeded
    );
    assert_eq!(
        scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(text.chars().count()), &policy)
            .expect("fits the cap")
            .into_owned(),
        text
    );
    let answer = scrub_log_text_with_limit(text, RuleSet::EMPTY, Some(4), &policy)
        .expect("the policy answers");
    assert!(
        matches!(answer, Cow::Owned(_)),
        "an unread input is never borrowed"
    );
    assert_eq!(answer, "***");
}

#[test]
fn the_token_query_family_masks_under_the_extended_set() {
    // The evidenced `_token` family: `access_token=` is the canonical
    // CWE-598 leak shape, `refresh_token=`/`oauth_token=`/`auth_token=`
    // its OAuth and session siblings, and `session_token=`,
    // `aws_session_token=`, `bearer_token=` the cloud spellings.
    assert_eq!(
        scrub(
            "https://idp.example.com/sso?client_id=abc&access_token=supersecret123",
            RuleSet::ALL
        ),
        "https://idp.example.com/sso?client_id=abc&access_token=***"
    );
    assert_eq!(
        scrub(
            "https://x/?refresh_token=rt99&oauth_token=ot77",
            RuleSet::ALL
        ),
        "https://x/?refresh_token=***&oauth_token=***"
    );
    assert_eq!(
        scrub("https://x/?auth_token=at55", RuleSet::ALL),
        "https://x/?auth_token=***"
    );
    assert_eq!(
        scrub(
            "https://x/?session_token=st1&aws_session_token=st2",
            RuleSet::ALL
        ),
        "https://x/?session_token=***&aws_session_token=***"
    );
}

#[test]
fn log_presets_name_the_union_of_their_rule_bits() {
    assert_eq!(RuleSet::from_preset("default"), Some(RuleSet::DEFAULT));
    assert_eq!(RuleSet::from_preset("all"), Some(RuleSet::ALL));
    // A preset is a selection, never a rule name, so the two spellings
    // cannot silently shadow each other.
    for preset in ["default", "all"] {
        assert_eq!(RuleSet::from_name(preset), None, "{preset}");
    }
    for alias in ["none", "structured", "rules", ""] {
        assert_eq!(RuleSet::from_preset(alias), None, "{alias}");
    }
    let union = |rules: &[LogRule]| {
        rules
            .iter()
            .fold(RuleSet::EMPTY, |set, rule| set | RuleSet::from_rule(*rule))
    };
    assert_eq!(union(&LogRule::ALL[..11]), RuleSet::DEFAULT);
    assert_eq!(union(LogRule::ALL), RuleSet::ALL);
}

#[test]
fn lane_spans_merge_start_end_lane_order_and_drop_exact_duplicates() {
    let first: &[(usize, usize)] = &[(0, 3), (4, 6)];
    let second: &[(usize, usize)] = &[(0, 5), (4, 6)];
    let third: &[(usize, usize)] = &[(1, 2)];
    assert_eq!(
        merge_lane_spans(&[first, second, third]),
        vec![(0, 5), (0, 3), (1, 2), (4, 6)]
    );
    assert_eq!(merge_lane_spans(&[]), Vec::<(usize, usize)>::new());
    // A single non-empty owned lane is returned from its own buffer.
    let single = vec![(1, 3), (5, 8)];
    let expected = single.clone();
    assert_eq!(merge_owned_lane_spans(vec![Vec::new(), single]), expected);
}

#[test]
fn preset_spans_fuse_each_lane_once_and_contain_the_single_rule_spans() {
    // A text every family fires somewhere in.
    let text = "postgres://u:pw@h/db\nDETAIL: row\n\
                Authorization: Bearer abcdef123456\n\
                Proxy-Authorization: Basic dXNlcjpwYXNz\n\
                Cookie: sid=abc; theme=dark\n\
                access_token=abc\n\
                eyJabcdefghij.eyJabcdefghij.abcdefghij\n\
                ?X-Amz-Signature=abcdef&password=p1\n\
                host=h password=p2 AKIAABCDEFGHIJKLMNOP\n\
                -----BEGIN PRIVATE KEY-----\nabc\n\
                https://token@host key=abc";
    let spans = RuleSet::ALL.spans(text);
    assert!(!spans.is_empty());
    assert!(spans.windows(2).all(|pair| pair[0].0 <= pair[1].0));
    assert!(
        spans.windows(2).all(|pair| pair[0] != pair[1]),
        "exact duplicates are reported once: {spans:?}"
    );
    assert!(
        spans
            .iter()
            .all(|&(start, end)| start <= end && end <= text.len())
    );
    // The fused lanes are the same scanners the single rules run, so every
    // single-rule span survives inside (or as) a preset span. The widest
    // userinfo mode and the combined conninfo pass can only widen.
    for &rule in LogRule::ALL {
        for (start, end) in RuleSet::from_rule(rule).spans(text) {
            assert!(
                spans
                    .iter()
                    .any(|&(outer_start, outer_end)| { outer_start <= start && end <= outer_end }),
                "{rule:?}: ({start}, {end}) not covered by {spans:?}"
            );
        }
    }
    // Adjacent lanes stay distinct: the userinfo mask ends where the
    // escaped-newline DETAIL deletion starts, so one splice emits two
    // replacement runs.
    let divergent = "https://u:p@h\\nDETAIL:secret";
    assert_eq!(
        RuleSet::ALL.spans(divergent),
        vec![(8, 13), (13, 28)],
        "the single-stage report keeps adjacent spans separate"
    );
    // Both auth grammars report the same value span on this header, and
    // the merge emits it once.
    let shared = "Proxy-Authorization: Basic dXNlcjpwYXNz";
    let auth = RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED;
    assert_eq!(
        RuleSet::from_rule(LogRule::AuthHeaders).spans(shared),
        RuleSet::from_rule(LogRule::AuthHeadersExtended).spans(shared)
    );
    assert_eq!(auth.spans(shared), vec![(27, 39)]);
}

#[test]
fn log_default_and_all_preset_spans_match_scrub_log_text_and_per_family_lanes() {
    fn splice_unioned(text: &str, spans: &[(usize, usize)]) -> String {
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for &(start, end) in spans {
            if let Some(last) = merged.last_mut()
                && start < last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        let mut out = String::with_capacity(text.len());
        let mut emitted = 0;
        for (start, end) in merged {
            out.push_str(&text[emitted..start]);
            out.push_str("***");
            emitted = end;
        }
        out.push_str(&text[emitted..]);
        out
    }

    // Representative multi-family fixtures (excluding DETAIL deletion,
    // whose replacement is empty in `scrub_log_text`), plus nested-anchor
    // interactions between auth, userinfo, query, and secret lanes.
    let fixtures = [
        "postgres://u:pw@h/db?api_key=s1&password=p1",
        "Authorization: Bearer abcdef123456 Cookie: sid=abc; theme=dark",
        "Proxy-Authorization: Basic dXNlcjpwYXNz access_token=tok1",
        "eyJabcdefghij.eyJabcdefghij.abcdefghij ?X-Amz-Signature=abcdef",
        "host=h password=p2 AKIAABCDEFGHIJKLMNOP",
        "Bearer status-secret https://token@host key=bare-secret",
        "Authorization: SCRAM-SHA-256 secret123 -----BEGIN PRIVATE KEY-----\nabc",
        "Authorization: Bearer https://'@h",
        "https://u:p@h/path?token=t1&secret=s2",
    ];

    let presets: [(&str, RuleSet, &[&str]); 2] = [
        ("log:default", RuleSet::DEFAULT, &LOG_RULES_DEFAULT_NAMES),
        ("log:all", RuleSet::ALL, LOG_RULES_ALL_NAMES),
    ];

    for (label, rules, names) in presets {
        let active_rules: Vec<LogRule> = names
            .iter()
            .map(|name| LogRule::from_name(name).expect("exported name parses"))
            .collect();
        for text in fixtures {
            let spans = rules.spans(text);
            // Splicing the preset's unioned spans with `***` matches
            // `scrub_log_text` on every non-DETAIL, single-round fixture.
            assert_eq!(
                splice_unioned(text, &spans),
                scrub_log_text(text, rules).as_ref(),
                "{label} vs scrub_log_text on {text:?}"
            );
            // Every individual rule in the preset's exported tuple is
            // covered by the preset's fused spans. Strict and API-key
            // lanes are active-owner gated: standalone they fail closed
            // over foreign anchors that the preset delegates to the
            // owning lanes, so their standalone span is intentionally
            // wider than the preset's own span.
            for &rule in &active_rules {
                if matches!(rule, LogRule::AuthHeadersStrict | LogRule::ApiKeyHeaders) {
                    continue;
                }
                for (start, end) in RuleSet::from_rule(rule).spans(text) {
                    assert!(
                        spans.iter().any(|&(os, oe)| os <= start && end <= oe),
                        "{label} missing {rule:?} span ({start}, {end}) on {text:?}: {spans:?}"
                    );
                }
            }
        }
    }
    // Opt-in lanes fire under `log:all` and stay untouched under `log:default`.
    let opt_in = "key=bare-secret Bearer status-secret https://token@host";
    assert!(RuleSet::DEFAULT.spans(opt_in).is_empty());
    assert_eq!(RuleSet::ALL.spans(opt_in).len(), 3);
}

#[test]
fn every_log_rule_reports_the_spans_the_chain_splices() {
    assert_eq!(LogRule::ALL.len(), LOG_RULES_ALL_NAMES.len());
    for (index, name) in LOG_RULES_ALL_NAMES.iter().enumerate() {
        assert_eq!(
            LogRule::from_name(name),
            Some(LogRule::ALL[index]),
            "{name}"
        );
    }
    assert_eq!(LogRule::from_name("not_a_rule"), None);
    // One text every rule fires somewhere in.
    let text = "postgres://u:pw@h/db\nDETAIL: row\n\
                Authorization: Bearer abcdef123456\n\
                Proxy-Authorization: Basic dXNlcjpwYXNz\n\
                x-api-key: sk-live-abcdef123456\n\
                Cookie: sid=abc; theme=dark\n\
                access_token=abc\n\
                eyJabcdefghij.eyJabcdefghij.abcdefghij\n\
                ?X-Amz-Signature=abcdef&password=p1\n\
                host=h password=p2 AKIAABCDEFGHIJKLMNOP\n\
                -----BEGIN PRIVATE KEY-----\nabc\n\
                https://token@host key=abc";
    for &rule in LogRule::ALL {
        let set = RuleSet::from_rule(rule);
        let fired = scrub_log_text(text, set) != text;
        let spans = rule.spans(text);
        assert!(fired, "{rule:?} should fire on the fixture");
        assert!(
            fired == !spans.is_empty(),
            "{rule:?}: spans disagree with the chain"
        );
        assert!(
            spans.windows(2).all(|pair| pair[0].0 <= pair[1].0),
            "{rule:?}: ordered"
        );
    }
}

#[test]
fn one_call_returns_the_bounded_fixed_point() {
    for text in [
        "a\nDETAIL: v\npg://u:pw@h/db?password=x",
        "E('x\\nDETAIL: K=(v)')",
        "pg://u:p\\nDETAIL:x@h')",
        "a://u:***@h",
        "?password=***",
    ] {
        let once = scrub(text, RuleSet::ALL);
        assert_eq!(scrub(&once, RuleSet::ALL), once, "{text:?}");
    }
}

#[test]
fn a_param_mask_can_unblock_a_userinfo_match_on_a_later_round() {
    // Cross-rule multi-pass convergence: the first pass's conninfo value
    // eats the `/` capping the userinfo password run, so a later pass's
    // password span reaches the `@` and the userinfo rule fires; the next
    // pass re-matches the already-`***` password to itself, the fixed
    // point. The public call absorbs every pass, so its first result is
    // already stable.
    let text = "x://u:p&pwd=a/b&x@h";
    assert_eq!(
        scrub_log_text_once(text, RuleSet::DEFAULT),
        "x://u:p&pwd=***&x@h"
    );
    let out = scrub_log_text(text, RuleSet::DEFAULT);
    assert_eq!(out, "x://u:***@h");
    assert!(matches!(out, Cow::Owned(_)), "a firing call stays owned");
    assert_eq!(scrub_log_text(out.as_ref(), RuleSet::DEFAULT), out);
}

#[test]
fn one_call_absorbs_two_value_changing_rounds() {
    // The quoted conninfo value masks its non-canonical glued tail in one
    // round, which deletes the `/` that capped the userinfo password run;
    // the userinfo rule fires on the next round. Two value-changing
    // rounds, pinned so a future one-round "optimization" cannot silently
    // ship a partially redacted value.
    let text = "x://u:p&pwd='a'/b&x@h";
    assert_eq!(
        scrub_log_text_once(text, RuleSet::DEFAULT),
        "x://u:p&pwd=***&x@h"
    );
    let second = scrub_log_text_once("x://u:p&pwd=***&x@h", RuleSet::DEFAULT);
    assert_eq!(second, "x://u:***@h");
    let out = scrub_log_text(text, RuleSet::DEFAULT);
    assert_eq!(out, second);
    assert_eq!(scrub_log_text(out.as_ref(), RuleSet::DEFAULT), out);
}

fn reference_scrub_log_text_bounded<'a>(
    text: &'a str,
    rules: RuleSet,
    round_limit: usize,
) -> Cow<'a, str> {
    let mut current: Cow<'a, str> = Cow::Borrowed(text);
    for _ in 0..round_limit {
        match scrub_log_text_once(current.as_ref(), rules) {
            Cow::Borrowed(_) => return current,
            Cow::Owned(next) => {
                if next == current.as_ref() {
                    return Cow::Owned(next);
                }
                current = Cow::Owned(next);
            }
        }
    }
    Cow::Owned(FAIL_CLOSED_SCRUB.to_owned())
}

#[expect(
    clippy::ptr_arg,
    reason = "the helper asserts the Cow identity variant as well as the value"
)]
fn assert_same_cow(got: &Cow<'_, str>, want: &Cow<'_, str>, context: &str) {
    assert_eq!(got.as_ref(), want.as_ref(), "{context}");
    assert_eq!(
        matches!(got, Cow::Owned(_)),
        matches!(want, Cow::Owned(_)),
        "Cow identity variant differs for {context}"
    );
}

fn bounded_parity_texts() -> Vec<String> {
    [
        "",
        "plain log line status=200",
        "?pwd='a b'c&x=1",
        "x://u:p&pwd='a'/b&x@h",
        "x://u:p&pwd=***&x@h",
        "a\nDETAIL: v\npg://u:pw@h/db?password=x",
        "E('x\\nDETAIL: K=(v)')",
        "x://u:p\\nDETAIL:x@h'",
        "https://token@h postgres://u:p@db",
        "https://***@host",
        "AKIAABCDEFGHIJKLMNOPxoxb-1234-abcd,-----BEGIN RSA PRIVATE KEY-----",
        "AKIAABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789access_token=secret123",
        "AKIAABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789x-api-key: secret123",
        "Proxy-Authorization: 1234567890'Proxy-Authorization: ",
        "Authorization: Bearer \"secret\"&status=200",
        "\"authorization=Bearer \"\":: 401 \" authorization=Bearer \"\"=b&tail &Bearer SECRETMARK42",
        "access_token=\"***\"} status=200",
        r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
        r"\\password/x-api-key: pwdToken \'",
        "Authorization: SSWS tok123",
        "Authorization: SSWS ***",
        "Authorization: CustomScheme secretword",
        "?authorization=unable to&next=1",
        "{\"Authorization\": \"Unsupported token expired 401\"}",
        "Cookie: sid=secret123; theme=dark",
        "access_token=secret123&refresh_token=second",
        r#"{"hdr": "access_token=\"secret\\\\\"&"}"#,
        "X-Amz-Signature=abc123",
        "-----BEGIN RSA PRIVATE KEY-----\nabc",
        "https://token@host",
        "https://u:pass@host",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

fn bounded_parity_rulesets() -> Vec<RuleSet> {
    let mut rulesets: Vec<RuleSet> = LogRule::ALL
        .iter()
        .copied()
        .map(RuleSet::from_rule)
        .collect();
    rulesets.extend([
        RuleSet::EMPTY,
        RuleSet::DEFAULT,
        RuleSet::ALL,
        RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL,
        RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_PASSWORDLESS,
        RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO_PASSWORDLESS,
        RuleSet::URI_QUERY_CREDS_EXTENDED | RuleSet::LIBPQ_CONNINFO_CREDS,
        RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
        RuleSet::COOKIE_HEADERS | RuleSet::OAUTH_TOKENS,
        RuleSet::API_KEY_HEADERS | RuleSet::URI_QUERY_CREDS_EXTENDED,
        RuleSet::SECRET_TOKENS | RuleSet::PEM_KEY_TRUNCATED,
    ]);
    rulesets
}

#[test]
fn proven_one_round_selections_match_a_single_chain_round() {
    let both_userinfo = RuleSet::URI_USERINFO | RuleSet::URI_USERINFO_FULL;
    let full_passwordless = RuleSet::URI_USERINFO_FULL | RuleSet::URI_USERINFO_PASSWORDLESS;
    let cases: &[(RuleSet, &[&str])] = &[
        (RuleSet::EMPTY, &["plain", "?password=secret"]),
        (
            RuleSet::URI_USERINFO,
            &["pg://u:p\\nDETAIL:x@h'", "https://u:p@host"],
        ),
        (
            RuleSet::URI_USERINFO_FULL,
            &[
                "https://token@h postgres://u:p@db",
                "https://u:p@ss\\nDETAIL:x",
            ],
        ),
        (
            both_userinfo,
            &[
                "https://token@h postgres://u:p@db",
                "https://u:p@ss\\nDETAIL:x",
            ],
        ),
        (
            RuleSet::URI_USERINFO_PASSWORDLESS,
            &["https://token@host", "https://***@host"],
        ),
        (
            full_passwordless,
            &["https://token@host", "https://u:p@host"],
        ),
        (
            RuleSet::PG_DETAIL_LINES,
            &[
                "a\nDETAIL: v\nb",
                "a\n    +   | DETAIL: v\nb",
                "E('x\\nDETAIL: K=(v)')",
            ],
        ),
        (
            RuleSet::COOKIE_HEADERS,
            &["Cookie: sid=secret123; theme=dark"],
        ),
        (
            RuleSet::JWT_TOKENS,
            &["Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln"],
        ),
        (
            RuleSet::PRESIGNED_URL_SIGS,
            &["?X-Amz-Signature=abc123&x=1", "?sig=abc123"],
        ),
        (
            RuleSet::PEM_KEY_TRUNCATED,
            &["-----BEGIN RSA PRIVATE KEY-----\nabc"],
        ),
    ];
    for &(rules, texts) in cases {
        assert!(
            rules.is_one_round_fixed_point(),
            "{rules:?} should take the one-round path"
        );
        for text in texts {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(
                scrub_log_text_once(once.as_ref(), rules).as_ref(),
                once.as_ref(),
                "not a one-round value fixed point: {rules:?} on {text:?}"
            );
            assert_same_cow(
                &scrub_log_text(text, rules),
                &once,
                &format!("single-round fast path: {rules:?} on {text:?}"),
            );
        }
    }
}

#[test]
fn non_idempotent_selections_stay_on_the_bounded_loop() {
    let cases: &[(RuleSet, &str)] = &[
        (
            RuleSet::SECRET_TOKENS,
            "AKIAABCDEFGHIJKLMNOPxoxb-1234-abcd,-----BEGIN RSA PRIVATE KEY-----",
        ),
        (
            RuleSet::AUTH_HEADERS,
            "\"authorization=Bearer \"\":: 401 \" authorization=Bearer \"\"=b&tail &Bearer SECRETMARK42",
        ),
        (
            RuleSet::AUTH_HEADERS_EXTENDED,
            "Authorization: Bearer \"secret\"&status=200",
        ),
        (
            RuleSet::AUTH_HEADERS_STRICT,
            "Proxy-Authorization: 1234567890'Proxy-Authorization: ",
        ),
        (
            RuleSet::OAUTH_TOKENS,
            r#"{"hdr": "access_token=\"secret\\\\\"&"}"#,
        ),
        (
            RuleSet::API_KEY_HEADERS,
            r"\\password/x-api-key: pwdToken \'",
        ),
        (
            RuleSet::URI_QUERY_CREDS,
            r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
        ),
        (
            RuleSet::URI_QUERY_CREDS_EXTENDED,
            r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
        ),
        (
            RuleSet::LIBPQ_CONNINFO_CREDS,
            r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
        ),
        (
            RuleSet::URI_QUERY_CREDS_BARE,
            r#"{"a":"?password=secret", ("https://x?password=secret2")"#,
        ),
    ];
    for &(rules, text) in cases {
        assert!(
            !rules.is_one_round_fixed_point(),
            "{rules:?} must not take the one-round path"
        );
        let once = scrub_log_text_once(text, rules).into_owned();
        let twice = scrub_log_text_once(&once, rules).into_owned();
        assert_ne!(
            once, twice,
            "{rules:?} fixture must exercise a second round on {text:?}"
        );
        let want = reference_scrub_log_text_bounded(text, rules, MAX_SCRUB_ROUNDS);
        assert_same_cow(
            &scrub_log_text(text, rules),
            &want,
            &format!("bounded convergence: {rules:?} on {text:?}"),
        );
    }
}

#[test]
fn bounded_fixed_point_matches_full_chain_round_reference() {
    let texts = bounded_parity_texts();
    let rulesets = bounded_parity_rulesets();
    for text in &texts {
        for &rules in &rulesets {
            let public = scrub_log_text(text, rules);
            let want = reference_scrub_log_text_bounded(text, rules, MAX_SCRUB_ROUNDS);
            assert_same_cow(
                &public,
                &want,
                &format!("public fixed point: {rules:?} on {text:?}"),
            );
            for limit in 0..=4 {
                let got = scrub_log_text_bounded(text, rules, limit);
                let want = reference_scrub_log_text_bounded(text, rules, limit);
                assert_same_cow(
                    &got,
                    &want,
                    &format!("bounded fixed point: {rules:?} limit {limit} on {text:?}"),
                );
            }
        }
    }
}

#[test]
fn bounded_fixed_point_matches_full_chain_reference_on_glued_frames() {
    const FRAGMENTS: &[&str] = &[
        "Authorization: ",
        "Proxy-Authorization: ",
        "CustomScheme ",
        "SSWS ",
        "Bearer ",
        "Basic ",
        "Cookie: ",
        "Set-Cookie: ",
        "x-api-key: ",
        "?password=",
        "&password=",
        "password=",
        "access_token=",
        "sig=",
        "DETAIL:",
        "\\n",
        "\\r",
        "://",
        "https://",
        "user",
        ":pass",
        "@host",
        "/",
        "'",
        "\"",
        "\\",
        "***",
        "(",
        ")",
        "{",
        "}",
        "[",
        "]",
        "\n",
        " ",
        ";",
        ",",
        "AKIAABCDEFGHIJKLMNOP",
        "xoxb-1234-abcd",
        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln",
        "-----BEGIN RSA PRIVATE KEY-----",
    ];
    let rulesets = bounded_parity_rulesets();
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut next = || {
        state = state
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        state
    };
    for _ in 0..128 {
        let count = (next() % 6 + 1) as usize;
        let mut text = String::new();
        for _ in 0..count {
            let fragment = FRAGMENTS[(next() as usize) % FRAGMENTS.len()];
            text.push_str(fragment);
        }
        for &rules in &rulesets {
            for limit in [1usize, 2, 3, 4] {
                let got = scrub_log_text_bounded(&text, rules, limit);
                let want = reference_scrub_log_text_bounded(&text, rules, limit);
                assert_same_cow(
                    &got,
                    &want,
                    &format!("bounded parity on glued frame: {rules:?} limit {limit} on {text:?}"),
                );
            }
        }
    }
}

#[test]
fn fast_path_and_bounded_paths_keep_the_owned_equal_mask_identity() {
    for (rules, text) in [
        (RuleSet::URI_USERINFO_PASSWORDLESS, "https://***@host"),
        (RuleSet::URI_USERINFO, "https://u:***@host"),
        (RuleSet::URI_USERINFO_FULL, "https://***@host"),
    ] {
        let once = scrub_log_text_once(text, rules);
        assert!(
            matches!(once, Cow::Owned(_)),
            "an equal mask edit still fires: {rules:?} on {text:?}"
        );
        assert_eq!(once.as_ref(), text);
        assert!(
            rules.is_one_round_fixed_point(),
            "{rules:?} should use the one-round path"
        );
        let public = scrub_log_text(text, rules);
        assert_eq!(public.as_ref(), text);
        assert!(
            matches!(public, Cow::Owned(_)),
            "the fast path must preserve Owned on an equal edit: {rules:?}"
        );
    }
}

#[test]
fn the_fail_closed_value_is_a_fixed_point_under_every_lane() {
    for rules in [RuleSet::ALL, RuleSet::DEFAULT]
        .into_iter()
        .chain(LogRule::ALL.iter().copied().map(RuleSet::from_rule))
    {
        assert_eq!(scrub_log_text(FAIL_CLOSED_SCRUB, rules), FAIL_CLOSED_SCRUB);
    }
}

#[test]
fn cap_exhaustion_fails_closed() {
    // Two rounds of the two-value-changing-round input leave it still
    // changing, so the bounded helper returns the fail-closed value
    // rather than the unstable partial redaction.
    let text = "x://u:p&pwd='a'/b&x@h";
    let capped = scrub_log_text_bounded(text, RuleSet::DEFAULT, 2);
    assert!(matches!(capped, Cow::Owned(_)));
    assert_eq!(capped, FAIL_CLOSED_SCRUB);
    // Two changes followed by a confirming third round: two rounds
    // exhaust while still changing, while three return the fixed point.
    assert_eq!(
        scrub_log_text_bounded(text, RuleSet::DEFAULT, 3),
        "x://u:***@h"
    );
    assert_eq!(
        scrub_log_text_bounded(text, RuleSet::DEFAULT, 4),
        "x://u:***@h"
    );
    // The production budget absorbs the same input to its true fixed
    // point, so the fallback is a cap artifact, not a policy on input.
    assert_eq!(
        scrub_log_text_bounded(text, RuleSet::DEFAULT, MAX_SCRUB_ROUNDS),
        "x://u:***@h"
    );
    // A single-rule non-idempotent selection has the same budget: two
    // value-changing secret-token rounds exhaust a two-round cap.
    let adjacency = "AKIAABCDEFGHIJKLMNOPxoxb-1234-abcd,-----BEGIN RSA PRIVATE KEY-----";
    assert_eq!(
        scrub_log_text_bounded(adjacency, RuleSet::SECRET_TOKENS, 2),
        FAIL_CLOSED_SCRUB
    );
    let settled = scrub_log_text_bounded(adjacency, RuleSet::SECRET_TOKENS, 3);
    assert_eq!(
        scrub_log_text(adjacency, RuleSet::SECRET_TOKENS).as_ref(),
        settled.as_ref()
    );
}

#[test]
fn empty_input_is_identity() {
    assert!(matches!(scrub_log_text("", RuleSet::ALL), Cow::Borrowed(_)));
}

#[test]
fn the_rule_presets_select_the_documented_sets() {
    // The default is exactly the eleven high-precision bits; ALL adds the
    // nine opt-in lanes and nothing else.
    let default_bits = RuleSet::URI_USERINFO.0
        | RuleSet::PG_DETAIL_LINES.0
        | RuleSet::AUTH_HEADERS.0
        | RuleSet::COOKIE_HEADERS.0
        | RuleSet::OAUTH_TOKENS.0
        | RuleSet::JWT_TOKENS.0
        | RuleSet::PRESIGNED_URL_SIGS.0
        | RuleSet::URI_QUERY_CREDS.0
        | RuleSet::URI_QUERY_CREDS_EXTENDED.0
        | RuleSet::LIBPQ_CONNINFO_CREDS.0
        | RuleSet::SECRET_TOKENS.0;
    assert_eq!(RuleSet::DEFAULT.0, default_bits);
    assert_eq!(
        RuleSet::ALL.0,
        default_bits
            | RuleSet::PEM_KEY_TRUNCATED.0
            | RuleSet::URI_USERINFO_FULL.0
            | RuleSet::BARE_BEARER.0
            | RuleSet::URI_QUERY_CREDS_BARE.0
            | RuleSet::AUTH_HEADERS_EXTENDED.0
            | RuleSet::URI_USERINFO_PASSWORDLESS.0
            | RuleSet::AUTH_HEADERS_STRICT.0
            | RuleSet::BARE_BEARER_STRICT.0
            | RuleSet::API_KEY_HEADERS.0
    );
    assert_eq!(LOG_RULES_DEFAULT_NAMES.len(), 11);
    assert_eq!(LOG_RULES_ALL_NAMES.len(), 20);
    assert_eq!(LOG_RULES_ALL_NAMES[..11], LOG_RULES_DEFAULT_NAMES);
    assert_eq!(
        LOG_RULES_ALL_NAMES[11..],
        [
            "pem_key_truncated",
            "uri_userinfo_full",
            "bare_bearer",
            "uri_query_creds_bare",
            "auth_headers_extended",
            "uri_userinfo_passwordless",
            "auth_headers_strict",
            "bare_bearer_strict",
            "api_key_headers",
        ],
        "the opt-in lanes are appended last"
    );
    for &name in LOG_RULES_ALL_NAMES {
        assert_eq!(
            RuleSet::from_name(name),
            LogRule::from_name(name).map(RuleSet::from_rule)
        );
    }
    assert_eq!(RuleSet::from_name("not_a_rule"), None);
}

#[test]
fn the_all_preset_composes_optin_lanes_with_the_default_chain() {
    // One assembled payload through the real entry point: a passwordless
    // authority, an escaped DETAIL run, a framed Authorization header, a
    // bare short Bearer token, a JWT, query credentials, and a vendor
    // secret. The default chain spares the opt-in shapes.
    let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FK";
    let text = format!(
        "provision failed: postgres://worker@db.internal:5432/prod\n\
         JobError('duplicate key\\nDETAIL:  Key (email)=(a@b) exists.')\n\
         Authorization: Bearer framed-token-1234567890\n\
         Bearer status-secret and token {jwt}\n\
         GET https://api.internal/v1?access_token=t1&password=hunter2\n\
         AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    );
    assert_eq!(
        scrub(&text, RuleSet::ALL),
        "provision failed: postgres://***@db.internal:5432/prod\n\
         JobError('duplicate key')\n\
         Authorization: Bearer ***\n\
         Bearer *** and token ***\n\
         GET https://api.internal/v1?access_token=***&password=***\n\
         AWS_SECRET_ACCESS_KEY=***"
    );
    assert_eq!(
        scrub(&text, RuleSet::DEFAULT),
        "provision failed: postgres://worker@db.internal:5432/prod\n\
         JobError('duplicate key')\n\
         Authorization: Bearer ***\n\
         Bearer status-secret and token ***\n\
         GET https://api.internal/v1?access_token=***&password=***\n\
         AWS_SECRET_ACCESS_KEY=***"
    );
}
