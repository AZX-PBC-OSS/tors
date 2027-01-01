use super::*;

#[test]
fn prose_tail_rejection_stays_consistent_across_candidate_scopes() {
    let text = "!! Bearer tok12345678";
    let anchors = PreservedAnchors::default();
    let mut memo = AnchorScanMemo::default();
    let expected = {
        let mut fresh = AnchorScanMemo::default();
        prose_tail_clean_end(
            text,
            0,
            BareFrameKind::FlattenedEq,
            anchors,
            TailSuffixMode::CredentialAware,
            &mut fresh,
        )
    };
    assert_eq!(expected, None);
    assert_eq!(
        prose_tail_clean_end(
            text,
            0,
            BareFrameKind::FlattenedEq,
            anchors,
            TailSuffixMode::CredentialAware,
            &mut memo,
        ),
        expected
    );
    assert_eq!(
        prose_tail_clean_end(
            text,
            1,
            BareFrameKind::FlattenedEq,
            anchors,
            TailSuffixMode::CredentialAware,
            &mut memo,
        ),
        expected
    );
    {
        let mut probe = memo.probe_local_state(AnchorProbeMode::Owner);
        assert_eq!(
            prose_tail_clean_end(
                text,
                0,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut probe,
            ),
            expected
        );
    }
    assert_eq!(
        prose_tail_clean_end(
            text,
            0,
            BareFrameKind::FlattenedEq,
            anchors,
            TailSuffixMode::CredentialAware,
            &mut memo,
        ),
        expected
    );
}

#[test]
fn prose_tail_cache_does_not_reuse_backslash_split_starts() {
    let text = r"\\tBearer tok12345678";
    let anchors = PreservedAnchors::default();
    let mut cached = AnchorScanMemo::default();
    assert_eq!(
        prose_tail_clean_end(
            text,
            0,
            BareFrameKind::FlattenedEq,
            anchors,
            TailSuffixMode::CredentialAware,
            &mut cached,
        ),
        Some(text.len())
    );
    for start in [1, 2] {
        let mut fresh = AnchorScanMemo::default();
        let expected = prose_tail_clean_end(
            text,
            start,
            BareFrameKind::FlattenedEq,
            anchors,
            TailSuffixMode::CredentialAware,
            &mut fresh,
        );
        assert_eq!(
            prose_tail_clean_end(
                text,
                start,
                BareFrameKind::FlattenedEq,
                anchors,
                TailSuffixMode::CredentialAware,
                &mut cached,
            ),
            expected,
            "start {start} must not reuse the cached clean tail"
        );
    }
    let mut fresh = AnchorScanMemo::default();
    assert_eq!(
        prose_tail_clean_end(
            text,
            1,
            BareFrameKind::FlattenedEq,
            anchors,
            TailSuffixMode::CredentialAware,
            &mut fresh,
        ),
        None
    );
}

#[test]
fn bare_fail_closed_tail_memo_matches_fresh_scans() {
    for text in [
        r#"key=b\"quoted value\" mid=1\\tail&next=2"#,
        r#"key=b\\\"quoted value\\\" mid=1\\tail&next=2"#,
    ] {
        for stop_at_amp in [false, true] {
            let mut shared = AnchorScanMemo::default();
            for from in 0..text.len() {
                let mut fresh = AnchorScanMemo::default();
                let expected = auth_bare_fail_closed_end(text, from, stop_at_amp, &mut fresh);
                let actual = auth_bare_fail_closed_end(text, from, stop_at_amp, &mut shared);
                assert_eq!(
                    actual,
                    expected,
                    "from {from} (byte {:?}), stop_at_amp {stop_at_amp}, text {text:?}",
                    text.as_bytes()[from]
                );
            }
        }
    }
}

#[test]
fn auth_bare_query_value_tail_memo_matches_fresh_scans() {
    for text in [
        r#"a"x&y""#,
        r#"key="quoted value" mid=1&next=2"#,
        r#"a\"x&y\" b&c"#,
        r#"a\\"x&y\\"&z"#,
        r#"key="unclosed & secret tail"#,
        r#"{"hdr": "a\\"x&y\\"", "next": "safe"}"#,
    ] {
        for ascending in [true, false] {
            let mut shared = AnchorScanMemo::default();
            let mut pairs: Vec<(usize, usize)> = Vec::new();
            for start in 0..=text.len() {
                for end in start..=text.len() {
                    pairs.push((start, end));
                }
            }
            if !ascending {
                pairs.reverse();
            }
            for (start, end) in pairs {
                let mut fresh = AnchorScanMemo::default();
                let expected_fail_closed =
                    auth_bare_query_value_has_fail_closed_quote(text, start, end, &mut fresh);
                let actual_fail_closed =
                    auth_bare_query_value_has_fail_closed_quote(text, start, end, &mut shared);
                assert_eq!(
                    actual_fail_closed, expected_fail_closed,
                    "fail-closed stop at start {start}, end {end}, ascending {ascending}, text {text:?}"
                );
                let mut fresh = AnchorScanMemo::default();
                let expected = auth_bare_query_value_end(text, start, end, &mut fresh);
                let actual = auth_bare_query_value_end(text, start, end, &mut shared);
                assert_eq!(
                    actual, expected,
                    "start {start}, end {end}, ascending {ascending}, text {text:?}"
                );
            }
        }
    }
}

#[test]
fn handoff_tail_cache_isolates_anchor_probe_stop_context() {
    let mut saw_accept = false;
    let mut saw_reject = false;
    for text in ["), key=b) ", r#"), key=b), "k": "v"x-api-key: z"#] {
        let mut memo = AnchorScanMemo::default();
        for query_field in [false, true] {
            let mut fresh_outer = AnchorScanMemo::default();
            let expected_outer = handoff_tail_transition(text, 0, query_field, &mut fresh_outer);
            let mut fresh_probe = AnchorScanMemo::default();
            let expected_probe = {
                let mut probe = fresh_probe.probe_local_state(AnchorProbeMode::Owner);
                handoff_tail_transition(text, 0, query_field, &mut probe)
            };
            assert_eq!(
                handoff_tail_transition(text, 0, query_field, &mut memo),
                expected_outer,
                "outer memo must match fresh on {text:?} query_field {query_field}"
            );
            {
                let mut probe = memo.probe_local_state(AnchorProbeMode::Owner);
                assert_eq!(
                    handoff_tail_transition(text, 0, query_field, &mut probe),
                    expected_probe,
                    "owner probe must match fresh on {text:?} query_field {query_field}"
                );
            }
            saw_accept |=
                expected_outer == TailDecision::Accept || expected_probe == TailDecision::Accept;
            saw_reject |=
                expected_outer == TailDecision::Reject || expected_probe == TailDecision::Reject;
        }
    }
    assert!(
        saw_accept && saw_reject,
        "the fixed cases must cover both cached Accept and Reject transitions"
    );
}

#[test]
fn active_owner_anchor_handoffs_are_coverage_complete() {
    for (text, want) in [
        (
            "x-api-key: access_token=secret123",
            "x-api-key: access_token=***",
        ),
        ("x-api-key: access_token=prefix secret123", "x-api-key: ***"),
        ("x-api-key: refresh_token=tok1 tok2", "x-api-key: ***"),
        (
            "x-api-key: access_token: prefix secret123",
            "x-api-key: ***",
        ),
        ("x-api-key: access_token=\"tok1 secret2\"", "x-api-key: ***"),
        ("x-api-key: access_token=\"tok1\" secret2", "x-api-key: ***"),
        (
            "x-api-key: access_token=\\\"tok1\\\" secret2",
            "x-api-key: ***",
        ),
        ("x-api-key: access_token=tok1, k2", "x-api-key: ***"),
        ("x-api-key: access_token=tok1,k2", "x-api-key: ***"),
        ("x-api-key: access_token=tok1;secret2", "x-api-key: ***"),
        ("x-api-key: access_token=tok1\"secret2", "x-api-key: ***"),
        ("x-api-key: access_token=, secret123", "x-api-key: ***"),
        (
            "x-api-key: k1, access_token=prefix secret123",
            "x-api-key: ***",
        ),
        (
            "x-api-key: k1 access_token=prefix secret123",
            "x-api-key: ***",
        ),
        (
            "x-api-key: k1|access_token=prefix secret123",
            "x-api-key: ***",
        ),
        (
            "x-api-key: access_token=t1 refresh_token=t2 secret3",
            "x-api-key: ***",
        ),
        (
            "x-api-key: access_token=t1 refresh_token=t2 request failed",
            "x-api-key: ***",
        ),
        (
            "x-api-key: access_token=t1;refresh_token=t2 secret3",
            "x-api-key: ***",
        ),
        ("x-api-key: access_token=tok&secret2", "x-api-key: ***"),
        (
            "x-api-key: access_token=tok&status=200",
            "x-api-key: access_token=***&status=200",
        ),
        (
            "x-api-key: access_token=tok&refresh_token=tok2",
            "x-api-key: access_token=***&refresh_token=***",
        ),
        (
            "x_api_key=access_token=tok&next=1",
            "x_api_key=access_token=***&next=1",
        ),
        (
            "x-api-key: access_token=\"secret123\"",
            "x-api-key: access_token=\"***\"",
        ),
        (
            "x-api-key: access_token=secret123 status=200",
            "x-api-key: access_token=*** status=200",
        ),
        (
            "x-api-key: access_token=secret123, status=200",
            "x-api-key: access_token=***, status=200",
        ),
        (
            "x-api-key: access_token=t1 refresh_token=t2",
            "x-api-key: access_token=*** refresh_token=***",
        ),
        (
            "x-api-key: access_token=t1 Cookie: sid=secret2",
            "x-api-key: access_token=*** Cookie: ***",
        ),
        (
            "{\"msg\": \"x-api-key: access_token=secret123\", \"next\": \"safe\"}",
            "{\"msg\": \"x-api-key: access_token=***\", \"next\": \"safe\"}",
        ),
        (
            "Authorization: opaque_tok&next=1",
            "Authorization: ***&next=1",
        ),
        ("Authorization: CustomScheme abc&", "Authorization: ***&"),
        (
            "Authorization: access_token=prefix secret123",
            "Authorization: ***",
        ),
        (
            "Authorization: access_token: prefix secret123",
            "Authorization: ***",
        ),
        (
            "Authorization: Bearer access_token=prefix secret123",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer access_token=prefix",
            "Authorization: Bearer access_token=***",
        ),
        (
            "Authorization: CustomScheme access_token=prefix secret123",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme access_token=secret",
            "Authorization: *** access_token=***",
        ),
        (
            "Authorization: opaque_tok|access_token=tok1 tok2",
            "Authorization: ***",
        ),
        (
            "Authorization: opaque_tok|access_token=tok",
            "Authorization: ***|access_token=***",
        ),
        ("x-api-key: Cookie: \"sid=tok1\" secret2", "x-api-key: ***"),
        (
            "Authorization: Cookie: \"sid=tok1\" secret2",
            "Authorization: ***",
        ),
        ("x-api-key: Cookie: \"sid=tok1\", k2", "x-api-key: ***"),
        (
            "Authorization: Cookie: \\\"sid=tok1\\\" secret2",
            "Authorization: ***",
        ),
        (
            "x-api-key: Cookie: \"sid=a\" access_token=b c",
            "x-api-key: ***",
        ),
        (
            "x-api-key: Cookie: \"sid=tok1\"",
            "x-api-key: Cookie: \"***\"",
        ),
        (
            "Authorization: Cookie: \"sid=tok1\" status=200",
            "Authorization: Cookie: \"***\" status=200",
        ),
        (
            "x-api-key: Cookie: \"sid=a\" access_token=b",
            "x-api-key: Cookie: \"***\" access_token=***",
        ),
        ("x-api-key: Cookie: sid=secret123", "x-api-key: Cookie: ***"),
        (
            "x-api-key: Authorization: Custom secret123",
            "x-api-key: Authorization: ***",
        ),
        (
            "Authorization: x-api-key: secret123",
            "Authorization: x-api-key: ***",
        ),
        (
            "Authorization: Cookie: sid=secret123",
            "Authorization: Cookie: ***",
        ),
    ] {
        assert_fixed_point(text, RuleSet::ALL, want);
        assert!(!scrub(text, RuleSet::ALL).contains("secret"));
    }
}

#[test]
fn active_owner_gating_follows_the_rule_matrix() {
    let cases: &[(&[&str], &str, &str)] = &[
        (
            &["api_key_headers"],
            "x-api-key: Authorization: Custom secret123",
            "x-api-key: ***",
        ),
        (
            &[
                "api_key_headers",
                "oauth_tokens",
                "auth_headers",
                "auth_headers_extended",
            ],
            "x-api-key: Authorization: Bearer secret123",
            "x-api-key: ***",
        ),
        (
            &["api_key_headers", "cookie_headers"],
            "x-api-key: Cookie: sid=secret123",
            "x-api-key: Cookie: ***",
        ),
        (
            &["api_key_headers", "auth_headers_strict"],
            "x-api-key: Authorization: Bearer secret123",
            "x-api-key: Authorization: Bearer ***",
        ),
        (
            &["auth_headers_strict"],
            "x-api-key: Cookie: sid=secret123",
            "x-api-key: Cookie: sid=secret123",
        ),
        (
            &["auth_headers_strict"],
            "Authorization: Cookie: sid=secret123",
            "Authorization: ***",
        ),
        (
            &["auth_headers_strict"],
            "Authorization: Authorization: Bearer tok",
            "Authorization: Authorization: Bearer ***",
        ),
        (
            &["auth_headers_strict", "cookie_headers"],
            "Authorization: Cookie: sid=secret123",
            "Authorization: Cookie: ***",
        ),
    ];
    for &(names, text, want) in cases {
        let rules = names.iter().fold(RuleSet::EMPTY, |acc, &name| {
            acc | RuleSet::from_name(name).expect("known rule name")
        });
        assert_fixed_point(text, rules, want);
    }
    assert_fixed_point(
        "x-api-key: k1, x-api-key: k2",
        RuleSet::API_KEY_HEADERS,
        "x-api-key: ***, x-api-key: ***",
    );
    assert_fixed_point(
        "x-api-key: access_token=secret123",
        RuleSet::API_KEY_HEADERS,
        "x-api-key: ***",
    );
    // Every API-key, OAuth, and Authorization spelling gates the same way
    // under standalone and paired rule selections.
    for name in API_KEY_HEADER_NAMES {
        assert_fixed_point(
            &format!("{name}: secret123"),
            RuleSet::API_KEY_HEADERS,
            &format!("{name}: ***"),
        );
        assert_fixed_point(
            &format!("Authorization: {name}: secret123"),
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        );
        assert_fixed_point(
            &format!("Authorization: {name}: secret123"),
            RuleSet::AUTH_HEADERS_STRICT | RuleSet::API_KEY_HEADERS,
            &format!("Authorization: {name}: ***"),
        );
    }
    for name in OAUTH_KEY_NAMES {
        assert_fixed_point(
            &format!("Authorization: {name}=secret"),
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        );
        assert_fixed_point(
            &format!("Authorization: {name}=secret"),
            RuleSet::AUTH_HEADERS_STRICT | RuleSet::OAUTH_TOKENS,
            &format!("Authorization: {name}=***"),
        );
    }
    for name in AUTH_HEADER_NAMES {
        assert_fixed_point(
            &format!("{name}: secret123"),
            RuleSet::AUTH_HEADERS_STRICT,
            &format!("{name}: ***"),
        );
        assert_fixed_point(
            &format!("x-api-key: {name}: secret123"),
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        );
        assert_fixed_point(
            &format!("x-api-key: {name}: secret123"),
            RuleSet::API_KEY_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            &format!("x-api-key: {name}: ***"),
        );
    }
}

#[test]
fn non_strict_default_preserves_prose_after_complete_anchors() {
    for (text, want) in [
        (
            "Authorization: Bearer access_token=tok db connection dropped",
            "Authorization: Bearer *** db connection dropped",
        ),
        (
            "Authorization: Bearer x-api-key:tok request failed",
            "Authorization: Bearer *** request failed",
        ),
        (
            "Authorization: Bearer access_token=tok",
            "Authorization: Bearer access_token=***",
        ),
        (
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
        ),
    ] {
        assert_fixed_point(text, RuleSet::DEFAULT, want);
    }
}

#[test]
fn anchor_scan_memo_subsumes_interval_and_failed_chain_floods() {
    let flood = format!("x-api-key: {}{} secret", "access_token=a|".repeat(64), "");
    assert_eq!(
        scrub(&flood, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
        "x-api-key: ***"
    );
    let nested = format!("x-api-key: {}{}", "access_token=".repeat(64), "tok");
    assert_eq!(
        scrub(&nested, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
        "x-api-key: access_token=***"
    );
    let chain = format!("x-api-key: {}{} secret", "access_token=t;".repeat(64), "");
    assert_eq!(
        scrub(&chain, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
        "x-api-key: ***"
    );
    let cookie_chain = format!("x-api-key: {}{}secret", "Cookie: \"sid=a\" ".repeat(32), "");
    assert_eq!(
        scrub(
            &cookie_chain,
            RuleSet::API_KEY_HEADERS | RuleSet::COOKIE_HEADERS
        ),
        "x-api-key: ***"
    );
    let structural_chain = format!(
        "x-api-key: {}{} secret",
        "access_token=\"a\"}".repeat(400),
        ""
    );
    assert_eq!(
        scrub(
            &structural_chain,
            RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS
        ),
        "x-api-key: ***"
    );
    let quote_chain = format!("x-api-key: {}secret", "access_token=a\"&".repeat(400));
    assert_eq!(
        scrub(
            &quote_chain,
            RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS
        ),
        "x-api-key: ***"
    );
    let mut memo = AnchorScanMemo::default();
    let anchors = PreservedAnchors {
        oauth: true,
        ..PreservedAnchors::default()
    };
    let text = "x-api-key: access_token=a|access_token=b| secret";
    let second_pos = text[12..].find("access_token").expect("second anchor") + 12;
    let first = classify_anchor_at(text, 11).expect("oauth anchor");
    assert!(!is_delegable_anchor_at(
        text, first, anchors, false, &mut memo
    ));
    let second = classify_anchor_at(text, second_pos).expect("second oauth anchor");
    assert!(!is_delegable_anchor_at(
        text, second, anchors, false, &mut memo
    ));
    assert_eq!(
        scrub(text, RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS),
        "x-api-key: ***"
    );
}

#[test]
fn repeated_two_hop_failures_answer_the_same_as_fresh_candidates() {
    let text = "access_token=t;refresh_token=u secret";
    let first = classify_anchor_at(text, 0).expect("first OAuth anchor");
    let anchors = PreservedAnchors {
        oauth: true,
        ..PreservedAnchors::default()
    };
    let mut memo = AnchorScanMemo::default();
    for _ in 0..3 {
        let mut fresh = AnchorScanMemo::default();
        assert_eq!(
            is_delegable_anchor_at(text, first, anchors, false, &mut memo),
            is_delegable_anchor_at(text, first, anchors, false, &mut fresh)
        );
        assert!(!is_delegable_anchor_at(
            text, first, anchors, false, &mut memo
        ));
    }
}

#[test]
fn quoted_legacy_auth_values_return_the_same_span_repeatedly() {
    // Zero heap allocation for ordinary single-anchor values is proved
    // through the public entry point by tests/redaction_alloc_scaling.rs.
    for text in [
        r#"Authorization: Bearer "secret""#,
        "Authorization: Bearer 'secret'",
        r#"Authorization: Bearer \"secret\""#,
        "Authorization: Bearer Token secret",
        r#"Authorization: Bearer "Token secret""#,
    ] {
        let value_start = text.find("Bearer ").expect("scheme") + "Bearer ".len();
        let mut fresh = AnchorScanMemo::default();
        let expected = legacy_auth_value_span(
            text,
            value_start,
            false,
            false,
            PreservedAnchors::default(),
            &mut fresh,
        );
        assert!(expected.is_some(), "expected legacy span for {text:?}");
        let mut memo = AnchorScanMemo::default();
        for _ in 0..2 {
            assert_eq!(
                legacy_auth_value_span(
                    text,
                    value_start,
                    false,
                    false,
                    PreservedAnchors::default(),
                    &mut memo,
                ),
                expected,
                "legacy span drifted for {text:?}"
            );
        }
    }
}

#[test]
fn nested_empty_bearer_header_chains_are_recognized_consistently() {
    let text = "'Authorization: Bearer 'Authorization: Bearer ";
    let value_start = text.find("Bearer ").expect("scheme") + "Bearer ".len();
    let mut memo = AnchorScanMemo::default();
    for _ in 0..2 {
        assert!(legacy_quoted_content_is_empty_header_chain(
            text,
            value_start,
            &mut memo
        ));
    }
    let mut fresh = AnchorScanMemo::default();
    assert!(legacy_quoted_content_is_empty_header_chain(
        text,
        value_start,
        &mut fresh
    ));
}

#[test]
fn strict_lanes_preserve_anchors_at_value_start() {
    assert!(classify_anchor_at("abc", 3).is_none());
    assert!(classify_anchor_at("abc", 10).is_none());

    let pem = "-----BEGIN RSA PRIVATE KEY-----\n\
               MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n\
               -----END RSA PRIVATE KEY-----";
    let auth_pem = format!("Authorization: {pem}");
    let auth_bearer_pem = format!("Authorization: Bearer {pem}");
    let bare_bearer_pem = format!("Bearer {pem}");
    let api_key_pem = format!("x-api-key: {pem}");
    let quoted_auth_pem = format!("Authorization: \"{pem}\"");
    let quoted_api_key_pem = format!("x-api-key: \"{pem}\"");

    let cases: &[(&str, RuleSet, &str, &str, &str)] = &[
        (
            "Authorization: Cookie: sid=secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: Cookie: ***",
            "Authorization: Cookie: ***",
        ),
        (
            "x-api-key: Cookie: sid=secret123",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
            "x-api-key: Cookie: ***",
            "x-api-key: Cookie: ***",
        ),
        (
            "Authorization: Cookie : sid=secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: Cookie : ***",
            "Authorization: Cookie : ***",
        ),
        (
            "Authorization: x-api-key : secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: x-api-key : ***",
            "Authorization: x-api-key : secret123",
        ),
        (
            "Authorization: access_token = secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: access_token = ***",
            "Authorization: access_token = ***",
        ),
        (
            "Authorization: access_token=\"secret123\"",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: access_token=\"***\"",
            "Authorization: access_token=\"***\"",
        ),
        (
            r#"Authorization: access_token=\"secret123\""#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            r#"Authorization: access_token=\"***\""#,
            r#"Authorization: access_token=\"***\""#,
        ),
        (
            "Authorization: Authorization : Bearer secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Authorization : Bearer ***",
            "Authorization: Authorization : Bearer ***",
            "Authorization: Authorization : Bearer ***",
        ),
        (
            auth_pem.as_str(),
            RuleSet::AUTH_HEADERS_STRICT,
            auth_pem.as_str(),
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            auth_bearer_pem.as_str(),
            RuleSet::AUTH_HEADERS_STRICT,
            auth_bearer_pem.as_str(),
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
        ),
        (
            bare_bearer_pem.as_str(),
            RuleSet::BARE_BEARER_STRICT,
            bare_bearer_pem.as_str(),
            "Bearer ***",
            "Bearer ***",
        ),
        (
            api_key_pem.as_str(),
            RuleSet::API_KEY_HEADERS,
            api_key_pem.as_str(),
            "x-api-key: ***",
            "x-api-key: ***",
        ),
        (
            quoted_auth_pem.as_str(),
            RuleSet::AUTH_HEADERS_STRICT,
            quoted_auth_pem.as_str(),
            "Authorization: \"***\"",
            "Authorization: \"***\"",
        ),
        (
            quoted_api_key_pem.as_str(),
            RuleSet::API_KEY_HEADERS,
            quoted_api_key_pem.as_str(),
            "x-api-key: \"***\"",
            "x-api-key: \"***\"",
        ),
        (
            "Authorization: Bearer tok\"Cookie: sid=secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
            "Authorization: Bearer ***\"Cookie: ***",
            "Authorization: Bearer ***\"Cookie: ***",
        ),
        (
            "Authorization: CustomScheme \"a\"Cookie: sid=secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***Cookie: ***",
            "Authorization: CustomScheme ***Cookie: ***",
        ),
        (
            "Authorization: CustomScheme tok\"Cookie: sid=secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***\"Cookie: ***",
            "Authorization: CustomScheme tok\"Cookie: ***",
        ),
    ];

    for &(text, lane, want_lane, want_all, want_default) in cases {
        assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
        assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
        assert_eq!(
            scrub(text, RuleSet::DEFAULT),
            want_default,
            "default text={text:?}"
        );
        for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(
                scrub_log_text_once(&once, rules),
                once,
                "1-round fixed point failed for {rules:?} on {text:?}"
            );
            let out = scrub(text, rules);
            assert_eq!(scrub(&out, rules), out, "fixed point failed for {rules:?}");
        }
    }
    assert_eq!(
        scrub(auth_bearer_pem.as_str(), RuleSet::BARE_BEARER_STRICT),
        auth_bearer_pem
    );
    let pkcs8_pem = "-----BEGIN PRIVATE KEY-----\n\
                     MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQ\n\
                     -----END PRIVATE KEY-----";
    let pgp_pem = "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\
                   lQOYBF6xK7sBCADZ2r4\n\
                   -----END PGP PRIVATE KEY BLOCK-----";
    let auth_pkcs8 = format!("Authorization: {pkcs8_pem}");
    let auth_pgp = format!("Authorization: {pgp_pem}");

    let extra_valid_cases: &[(&str, RuleSet, &str, &str, &str)] = &[
        (
            "Authorization: Cookie: \"sid=secret123\"",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: Cookie: \"***\"",
            "Authorization: Cookie: \"***\"",
        ),
        (
            r#"Authorization: Cookie: \"sid=secret123\""#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            r#"Authorization: Cookie: \"***\""#,
            r#"Authorization: Cookie: \"***\""#,
        ),
        (
            r#"{"msg": "req Authorization: Cookie: sid=secret123"}"#,
            RuleSet::AUTH_HEADERS_STRICT,
            r#"{"msg": "req Authorization: ***"}"#,
            r#"{"msg": "req Authorization: Cookie: ***"}"#,
            r#"{"msg": "req Authorization: Cookie: ***"}"#,
        ),
        (
            "Authorization: Bearer tok'Cookie: sid=secret123'",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***'",
            "Authorization: Bearer ***'Cookie: ***'",
            "Authorization: Bearer ***'Cookie: ***'",
        ),
        (
            "Error('Authorization: Cookie: sid=secret123')",
            RuleSet::AUTH_HEADERS_STRICT,
            "Error('Authorization: ***')",
            "Error('Authorization: Cookie: ***')",
            "Error('Authorization: Cookie: ***')",
        ),
        (
            auth_pkcs8.as_str(),
            RuleSet::AUTH_HEADERS_STRICT,
            auth_pkcs8.as_str(),
            "Authorization: ***",
            "Authorization: ***",
        ),
        (
            auth_pgp.as_str(),
            RuleSet::AUTH_HEADERS_STRICT,
            auth_pgp.as_str(),
            "Authorization: ***",
            "Authorization: ***",
        ),
    ];

    for &(text, lane, want_lane, want_all, want_default) in extra_valid_cases {
        assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
        assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
        assert_eq!(
            scrub(text, RuleSet::DEFAULT),
            want_default,
            "default text={text:?}"
        );
        for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(
                scrub_log_text_once(&once, rules),
                once,
                "1-round fixed point failed for {rules:?} on {text:?}"
            );
        }
    }
}

#[test]
fn strict_lanes_fail_closed_on_owner_declined_anchors() {
    let cases: &[(&str, RuleSet, &str, &str, &str)] = &[
        (
            "Authorization: Cookie: plainsecretvalue",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: Cookie: plainsecretvalue",
        ),
        (
            "Authorization: Set-Cookie: plainsecretvalue",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: Set-Cookie: plainsecretvalue",
        ),
        (
            "Authorization: Cookie: \"plainsecretvalue\"",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: Cookie: \"plainsecretvalue\"",
        ),
        (
            "Authorization: Cookie: =secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: Cookie: =secret123",
        ),
        (
            "Authorization: Cookie: *** secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: Cookie: *** secret123",
        ),
        (
            "x-api-key: Cookie: plainsecretvalue",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
            "x-api-key: ***",
            "x-api-key: Cookie: plainsecretvalue",
        ),
        (
            "Authorization: tok Cookie: plainsecretvalue",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: tok Cookie: plainsecretvalue",
        ),
        (
            "Authorization: -----BEGIN secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: -----BEGIN secret123",
        ),
        (
            "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***\nsecret",
            "Authorization: ***\nsecret",
            "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
        ),
        (
            "x-api-key: \"-----BEGIN secret123\"",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: \"***\"",
            "x-api-key: \"***\"",
            "x-api-key: \"-----BEGIN secret123\"",
        ),
        (
            "x-api-key: \"-----BEGIN secret123",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: \"***",
            "x-api-key: \"***",
            "x-api-key: \"-----BEGIN secret123",
        ),
        (
            "Authorization: Bearer -----BEGIN secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer *** secret123",
            "Authorization: Bearer *** secret123",
            "Authorization: Bearer *** secret123",
        ),
        (
            "Bearer -----BEGIN secret123",
            RuleSet::BARE_BEARER_STRICT,
            "Bearer *** secret123",
            "Bearer *** secret123",
            "Bearer -----BEGIN secret123",
        ),
        (
            "Authorization: access_token=, secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: access_token=, secret123",
        ),
        (
            "Authorization: access_token=\"\" secret123",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: access_token=\"\" secret123",
        ),
        (
            r#"Authorization: access_token=\"\" secret123"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            r#"Authorization: access_token=\"\" secret123"#,
        ),
        (
            "Authorization: opaque_tok access_token=",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
            "Authorization: ***",
            "Authorization: opaque_tok ***",
        ),
        (
            "x-api-key: opaque_tok access_token=",
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
            "x-api-key: ***",
            "x-api-key: opaque_tok access_token=",
        ),
        (
            "Authorization: Bearer tok\"Cookie: plainsecretvalue",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
            "Authorization: Bearer ***",
        ),
    ];

    for &(text, lane, want_lane, want_all, want_default) in cases {
        assert_eq!(scrub(text, lane), want_lane, "lane={lane:?} text={text:?}");
        assert_eq!(scrub(text, RuleSet::ALL), want_all, "all text={text:?}");
        assert_eq!(
            scrub(text, RuleSet::DEFAULT),
            want_default,
            "default text={text:?}"
        );
        for rules in [lane, RuleSet::ALL, RuleSet::DEFAULT] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(
                scrub_log_text_once(&once, rules),
                once,
                "1-round fixed point failed for {rules:?} on {text:?}"
            );
        }
    }
}

#[test]
fn strict_auth_subsumption_preserves_active_owner_anchors() {
    let owners = RuleSet::API_KEY_HEADERS | RuleSet::COOKIE_HEADERS | RuleSet::OAUTH_TOKENS;
    let combos = [
        RuleSet::ALL,
        RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT | owners,
        RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::AUTH_HEADERS_STRICT | owners,
    ];
    for rules in combos {
        for scheme in ["Bearer", "Token", "Basic", "DPoP"] {
            for (anchor, secret, want_tail) in [
                ("x-api-key: ", "secret123", "x-api-key: ***"),
                ("Cookie: ", "sid=secret123", "Cookie: ***"),
            ] {
                let text = format!("Authorization: {scheme} {anchor}{secret}");
                let want = format!("Authorization: {scheme} {want_tail}");
                let out = scrub(&text, rules);
                assert_fixed_point(&text, rules, &want);
                assert!(
                    !out.contains(secret),
                    "{rules:?} leaked {secret} in {text:?}"
                );
            }
        }
        for scheme in AUTH_HEADER_SCHEMES {
            for (anchor, secret, want_tail) in [
                ("x-api-key: ", "secret123", "x-api-key: ***"),
                ("Cookie: ", "sid=secret123", "Cookie: ***"),
            ] {
                let text = format!("Authorization: {scheme} {anchor}{secret}");
                let want = format!("Authorization: {scheme} {want_tail}");
                assert_fixed_point(&text, rules, &want);
            }
        }
        for name in AUTH_HEADER_NAMES {
            assert_fixed_point(
                &format!("{name}: Bearer x-api-key: secret123"),
                rules,
                &format!("{name}: Bearer x-api-key: ***"),
            );
            assert_fixed_point(
                &format!("{name}=Bearer x-api-key: secret123&next=1"),
                rules,
                &format!("{name}=Bearer x-api-key: ***&next=1"),
            );
        }
        for (text, want) in [
            (
                "Authorization: x-api-key : secret123",
                "Authorization: x-api-key : ***",
            ),
            (
                "Authorization: access_token = secret123",
                "Authorization: access_token = ***",
            ),
            (
                "Authorization: proxy_authorization : secret123",
                "Authorization: proxy_authorization : ***",
            ),
            (
                "Authorization: Authorization: opaque_tok",
                "Authorization: Authorization: ***",
            ),
            (
                "Authorization: Bearer Authorization: opaque_tok",
                "Authorization: Bearer Authorization: ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for name in API_KEY_HEADER_NAMES {
            assert_fixed_point(
                &format!("Authorization: {name}: secret123"),
                rules,
                &format!("Authorization: {name}: ***"),
            );
            assert_fixed_point(
                &format!("Authorization: {name}=secret123"),
                rules,
                &format!("Authorization: {name}=***"),
            );
            assert_fixed_point(
                &format!("Authorization: Bearer {name}: secret123"),
                rules,
                &format!("Authorization: Bearer {name}: ***"),
            );
        }
        for name in OAUTH_KEY_NAMES {
            assert_fixed_point(
                &format!("Authorization: {name}: secret123"),
                rules,
                &format!("Authorization: {name}: ***"),
            );
            assert_fixed_point(
                &format!("Authorization: {name}=secret123"),
                rules,
                &format!("Authorization: {name}=***"),
            );
            assert_fixed_point(
                &format!("Authorization: Bearer {name}: secret123"),
                rules,
                &format!("Authorization: Bearer {name}: ***"),
            );
        }
    }
    for (text, want) in [
        ("Authorization: Cookie: sid=secret123", "Authorization: ***"),
        (
            "Authorization: Bearer x-api-key: secret123",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: access_token = secret123",
            "Authorization: ***",
        ),
    ] {
        let strict_alone = scrub(text, RuleSet::AUTH_HEADERS_STRICT);
        assert_eq!(strict_alone, want, "strict alone fails closed");
        assert_eq!(
            scrub(text, RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT),
            strict_alone
        );
    }
}

#[test]
fn standalone_auth_lanes_keep_masking_anchor_shaped_values() {
    for text in [
        "Authorization: Bearer Cookie:sid=secret123",
        "Authorization: Bearer access_token:secret123",
        "Authorization: Bearer access_token=secret123",
        "Authorization: Bearer x-api-key:secret123",
        "Authorization: Bearer x-api-key=secret123",
        "Authorization: Bearer Authorization=opaque_tok",
    ] {
        assert_fixed_point(text, RuleSet::AUTH_HEADERS, "Authorization: Bearer ***");
        assert_fixed_point(
            text,
            RuleSet::AUTH_HEADERS_EXTENDED,
            "Authorization: Bearer ***",
        );
    }
    for text in [
        "Authorization: DPoP Cookie:sid=secret123",
        "Authorization: DPoP access_token:secret123",
        "Authorization: DPoP x-api-key:secret123",
    ] {
        assert_fixed_point(
            text,
            RuleSet::AUTH_HEADERS_EXTENDED,
            "Authorization: DPoP ***",
        );
    }
    for text in [
        "Bearer Cookie:sid=secret123",
        "Bearer access_token:secret123",
        "Bearer access_token=secret123",
    ] {
        assert_fixed_point(text, RuleSet::AUTH_HEADERS, "Bearer ***");
    }
    for (rules, text, want) in [
        (
            RuleSet::AUTH_HEADERS | RuleSet::COOKIE_HEADERS,
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer Cookie:***",
        ),
        (
            RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
            "Authorization: Bearer access_token:secret123",
            "Authorization: Bearer access_token:***",
        ),
        (
            RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
            "Authorization: Bearer access_token=secret123",
            "Authorization: Bearer access_token=***",
        ),
        (
            RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer x-api-key:***",
        ),
        (
            RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer x-api-key=***",
        ),
        (
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::COOKIE_HEADERS,
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer Cookie:***",
        ),
        (
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
            "Authorization: Bearer access_token:secret123",
            "Authorization: Bearer access_token:***",
        ),
        (
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::API_KEY_HEADERS,
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer x-api-key:***",
        ),
        (
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::COOKIE_HEADERS,
            "Authorization: DPoP Cookie:sid=secret123",
            "Authorization: DPoP Cookie:***",
        ),
        (
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
            "Authorization: DPoP access_token:secret123",
            "Authorization: DPoP access_token:***",
        ),
        (
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::API_KEY_HEADERS,
            "Authorization: DPoP x-api-key:secret123",
            "Authorization: DPoP x-api-key:***",
        ),
        (
            RuleSet::AUTH_HEADERS | RuleSet::COOKIE_HEADERS,
            "Bearer Cookie:sid=secret123",
            "Bearer Cookie:***",
        ),
        (
            RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
            "Bearer access_token:secret123",
            "Bearer access_token:***",
        ),
        (
            RuleSet::AUTH_HEADERS | RuleSet::OAUTH_TOKENS,
            "Bearer access_token=secret123",
            "Bearer access_token=***",
        ),
    ] {
        assert_fixed_point(text, rules, want);
    }
}

#[test]
fn default_chain_preserves_cookie_oauth_and_mid_value_pem_anchors() {
    for (text, want) in [
        (
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
        ),
        (
            "Authorization: Bearer Set-Cookie: sid=secret123",
            "Authorization: Bearer Set-Cookie: ***",
        ),
        (
            "Authorization: Bearer access_token : secret123",
            "Authorization: Bearer access_token : ***",
        ),
        (
            "Authorization: Bearer access_token = secret123",
            "Authorization: Bearer access_token = ***",
        ),
        (
            "Authorization: \"Bearer Cookie: sid=secret123\"",
            "Authorization: \"Bearer Cookie: ***\"",
        ),
        (
            "Authorization: Bearer tok|Cookie: sid=secret123",
            "Authorization: Bearer ***|Cookie: ***",
        ),
        (
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer Authorization=opaque_tok",
            "Authorization: Bearer ***",
        ),
    ] {
        let out = scrub(text, RuleSet::DEFAULT);
        assert_eq!(out, want, "{text:?}");
        assert_eq!(scrub(&out, RuleSet::DEFAULT), want, "2-call fixed point");
        assert_eq!(
            scrub_log_text_once(&out, RuleSet::DEFAULT).as_ref(),
            want,
            "1-round fixed point"
        );
    }
    let pem =
        "Authorization: Bearer tok/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
    let once = scrub_log_text_once(pem, RuleSet::DEFAULT).into_owned();
    assert_eq!(once, "Authorization: Bearer ***/***");
    let out = scrub(pem, RuleSet::DEFAULT);
    assert!(!out.contains("BODY"));
    assert_eq!(scrub(&out, RuleSet::DEFAULT), out);
    assert_eq!(scrub_log_text_once(&out, RuleSet::DEFAULT).as_ref(), out);
}

#[test]
fn mid_value_anchor_and_star_run_semantics_stay_fixed_points() {
    for (text, rules, want) in [
        (
            "Authorization: Bearer tok1234567890|x-api-key: secret123",
            RuleSet::ALL,
            "Authorization: Bearer ***|x-api-key: ***",
        ),
        (
            "Authorization: Bearer Token tok1234567890|x-api-key: secret123",
            RuleSet::ALL,
            "Authorization: Bearer ***|x-api-key: ***",
        ),
        (
            "Authorization: Bearer x-api-key=secret123, secret456",
            RuleSet::ALL,
            "Authorization: Bearer x-api-key=***",
        ),
        (
            "Authorization: CustomScheme Bearer x-api-key=secret123, secret456",
            RuleSet::ALL,
            "Authorization: *** x-api-key=***",
        ),
        (
            "Authorization: client_assertion = secret123",
            RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::OAUTH_TOKENS,
            "Authorization: client_assertion = ***",
        ),
        (
            "Authorization: proxy_authorization : secret123",
            RuleSet::ALL,
            "Authorization: proxy_authorization : ***",
        ),
        (
            "Authorization: Bearer ***Cookie: sid=secret123",
            RuleSet::ALL,
            "Authorization: Bearer ***Cookie: ***",
        ),
        (
            "Authorization: Bearer ***Cookie: sid=secret123",
            RuleSet::DEFAULT,
            "Authorization: Bearer ***Cookie: ***",
        ),
        ("**Cookie: sid=secret123", RuleSet::ALL, "**Cookie: ***"),
        ("****Cookie: sid=secret123", RuleSet::ALL, "****Cookie: ***"),
        ("***x-api-key: secret123", RuleSet::ALL, "***x-api-key: ***"),
    ] {
        assert_fixed_point(text, rules, want);
        assert!(!want.contains("secret123") && !want.contains("secret456"));
        assert!(!want.contains("*****"), "star run grew in {want:?}");
    }
    for rules in [
        RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
        RuleSet::BARE_BEARER_STRICT | RuleSet::SECRET_TOKENS,
        RuleSet::ALL,
    ] {
        assert_fixed_point(
            "Bearer abcdef123456/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
            rules,
            "Bearer ***/***",
        );
    }
    assert_fixed_point(
        "Bearer abc/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
        RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
        "Bearer abc/***",
    );
}

#[test]
fn legacy_complement_covers_hyphen_unicode_and_outer_closers() {
    for (text, want) in [
        ("X-Authorization: Bearer abc", "X-Authorization: Bearer ***"),
        (
            "X-Authorization: Bearer x-api-key: secret123",
            "X-Authorization: Bearer x-api-key: ***",
        ),
        ("Authorİzation: Bearer abc", "Authorİzation: Bearer ***"),
        ("Authorızation: Bearer abc", "Authorızation: Bearer ***"),
        (
            "proxy_authorızation: Bearer abc",
            "proxy_authorızation: Bearer ***",
        ),
        (
            "Proxy-Authorization: Bearer x-api-key: secret123",
            "Proxy-Authorization: Bearer x-api-key: ***",
        ),
        (
            "X-Authorization: Bearer abc|Authorization: Bearer opaque_tok",
            "X-Authorization: Bearer ***|Authorization: Bearer ***",
        ),
        (
            "Bearer abcdefghijklmnop1|Authorization: Bearer opaque_tok",
            "Bearer ***|Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer *** Bearer 1234567890",
            "Authorization: Bearer *** Bearer ***",
        ),
        (
            "Authorization: Bearer *** Token a123456789012345",
            "Authorization: Bearer *** Token ***",
        ),
        ("bearer foo-bearer ab1234", "bearer *** ***"),
        (
            "(Authorization: Bearer abcdef123456)",
            "(Authorization: Bearer ***)",
        ),
        (
            "(Authorization: Bearer abcdef1234567890)",
            "(Authorization: Bearer ***)",
        ),
    ] {
        assert_fixed_point(text, RuleSet::ALL, want);
    }
}

#[test]
fn legacy_auth_prefilter_admits_unicode_folded_scheme_starts() {
    for (text, want) in [
        (
            "Authorization: Ba\u{17f}ic dXNlcjpwYXNz",
            "Authorization: Ba\u{17f}ic ***",
        ),
        (
            "Authorization: To\u{212a}en dXNlcjpwYXNz",
            "Authorization: To\u{212a}en ***",
        ),
        ("Ba\u{17f}ic abcdef1234567890", "Ba\u{17f}ic ***"),
        ("To\u{212a}en abcdef1234567890", "To\u{212a}en ***"),
    ] {
        assert_fixed_point(text, RuleSet::AUTH_HEADERS, want);
    }
}

#[test]
fn mid_value_pem_headers_are_preserved_across_auth_and_bare_bearer_lanes() {
    let pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
    let header = format!("Authorization: Bearer tok1234567890/{pem}");
    for rules in [RuleSet::AUTH_HEADERS, RuleSet::AUTH_HEADERS_EXTENDED] {
        let out = scrub(&header, rules);
        assert_eq!(out, format!("Authorization: Bearer ***/{pem}"));
        assert_eq!(scrub(&out, rules), out);
        assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
    }
    for rules in [
        RuleSet::AUTH_HEADERS | RuleSet::SECRET_TOKENS,
        RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::SECRET_TOKENS,
    ] {
        let out = scrub(&header, rules);
        assert!(
            !out.contains("BODY"),
            "{rules:?} leaked PEM body in {out:?}"
        );
        assert!(
            !out.contains("tok1234567890"),
            "{rules:?} leaked the prefix token in {out:?}"
        );
        assert_eq!(scrub(&out, rules), out);
        assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
    }
    for prefix in ["abcdef123456", "abcdef123456=="] {
        let bare = format!("Bearer {prefix}/{pem}");
        for rules in [RuleSet::BARE_BEARER, RuleSet::BARE_BEARER_STRICT] {
            let out = scrub(&bare, rules);
            assert_eq!(out, format!("Bearer ***/{pem}"));
            assert_eq!(scrub(&out, rules), out);
            assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
        }
        for rules in [
            RuleSet::BARE_BEARER | RuleSet::SECRET_TOKENS,
            RuleSet::BARE_BEARER_STRICT | RuleSet::SECRET_TOKENS,
        ] {
            let out = scrub(&bare, rules);
            assert!(
                !out.contains("BODY"),
                "{rules:?} leaked PEM body in {out:?}"
            );
            assert!(
                !out.contains(prefix),
                "{rules:?} leaked the prefix token in {out:?}"
            );
            assert_eq!(scrub(&out, rules), out);
            assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
        }
    }
    let no_owner = format!("Authorization: Bearer tok/{pem}");
    assert_eq!(
        scrub(&no_owner, RuleSet::AUTH_HEADERS_EXTENDED),
        format!("Authorization: Bearer ***/{pem}")
    );
}

#[test]
fn legacy_complement_preserves_strict_frame_after_unicode_boundary() {
    for (text, want) in [
        (
            "Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
            "Bearer ***éAuthorization: Bearer ***",
        ),
        (
            "X-Authorization: Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
            "X-Authorization: Bearer ***éAuthorization: Bearer ***",
        ),
        (
            "Bearer abc1éAuthorization: Bearer opaque_tok",
            "Bearer ***éAuthorization: Bearer ***",
        ),
    ] {
        assert_fixed_point(text, RuleSet::ALL, want);
    }
}

#[test]
fn strict_scheme_less_value_preserves_owner_anchor_after_unicode_boundary() {
    assert_fixed_point(
        "Authorization: opaqueéCookie: sid=secret123",
        RuleSet::ALL,
        "Authorization: ***éCookie: ***",
    );
}

#[test]
fn active_legacy_auth_headers_preserve_owner_valid_nested_legacy_anchors() {
    for (text, legacy_want) in [
        (
            "Authorization: Bearer X-Authorization: Basic secret123",
            "Authorization: Bearer X-Authorization: Basic ***",
        ),
        (
            "Authorization: Bearer Author\u{0130}zation: Basic secret123",
            "Authorization: Bearer Author\u{0130}zation: Basic ***",
        ),
        (
            "Authorization: Bearer Author\u{0131}zation: Basic secret123",
            "Authorization: Bearer Author\u{0131}zation: Basic ***",
        ),
        (
            "Authorization: Bearer X-Custom-Authorization: Basic secret123",
            "Authorization: Bearer X-Custom-Authorization: Basic ***",
        ),
        (
            "Authorization: Bearer X-Very-Long-Custom-Prefix-Authorization: Basic secret123",
            "Authorization: Bearer X-Very-Long-Custom-Prefix-Authorization: Basic ***",
        ),
        (
            "Authorization: Bearer tok|X-Authorization: Basic secret123",
            "Authorization: Bearer ***|X-Authorization: Basic ***",
        ),
        (
            "Authorization: Bearer tok|Author\u{0130}zation: Basic secret123",
            "Authorization: Bearer ***|Author\u{0130}zation: Basic ***",
        ),
    ] {
        for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS] {
            assert_fixed_point(text, rules, legacy_want);
            assert!(!scrub(text, rules).contains("secret123"));
        }
        // Strict and API-key lanes never delegate to the legacy lane;
        // they fail closed across legacy anchor shapes.
        assert_fixed_point(text, RuleSet::ALL, "Authorization: Bearer ***");
        assert_fixed_point(
            text,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***",
        );
    }
    // Canonical nested Authorization is owned by strict itself and keeps
    // its scheme frame.
    for rules in [RuleSet::DEFAULT, RuleSet::ALL, RuleSet::AUTH_HEADERS] {
        assert_fixed_point(
            "Authorization: Bearer Authorization: Basic secret123",
            rules,
            "Authorization: Bearer Authorization: Basic ***",
        );
    }

    // API-key headers never delegate to legacy auth anchors.
    for rules in [RuleSet::ALL, RuleSet::API_KEY_HEADERS] {
        assert_fixed_point(
            "x-api-key: X-Authorization: Basic secret123",
            rules,
            "x-api-key: ***",
        );
        assert_fixed_point(
            "x-api-key: X-Authorization: opaque_tok",
            rules,
            "x-api-key: ***",
        );
    }

    // Fail-closed negative pins: without a legacy scheme, nested legacy
    // headers must not be treated as anchors and leak an opaque token.
    for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS] {
        assert_fixed_point(
            "Authorization: Bearer Authorization=opaque_tok",
            rules,
            "Authorization: Bearer ***",
        );
        assert_fixed_point(
            "Authorization: Bearer X-Authorization:opaque_tok",
            rules,
            "Authorization: Bearer ***",
        );
    }
    assert_fixed_point(
        "Authorization: Bearer Authorization=opaque_tok",
        RuleSet::ALL,
        "Authorization: Bearer Authorization=***",
    );
    assert_fixed_point(
        "Authorization: Bearer X-Authorization:opaque_tok",
        RuleSet::ALL,
        "Authorization: Bearer ***",
    );
    assert_fixed_point(
        "Authorization: X-Authorization: opaque_tok",
        RuleSet::ALL,
        "Authorization: ***",
    );

    // Without `auth_headers` active, strict fails closed across a legacy
    // anchor shape instead of leaving its trailing scheme visible.
    assert_fixed_point(
        "Authorization: Bearer X-Authorization: Basic secret123",
        RuleSet::AUTH_HEADERS_STRICT,
        "Authorization: Bearer ***",
    );

    // Word-glued legacy frames fail their left-boundary check and must not
    // act as anchors that truncate a preceding strict or API-key walk.
    assert_fixed_point(
        "Authorization: Bearer \\cAuthor\u{0131}zation=Basic Basic secret123",
        RuleSet::ALL,
        "Authorization: Bearer ***",
    );
    assert_fixed_point(
        "x-api-key: x\\cauthorization\": Token Bearer secret123",
        RuleSet::AUTH_HEADERS | RuleSet::API_KEY_HEADERS,
        "x-api-key: ***",
    );
    assert_fixed_point(
        "x-api-key: x\\cauthorization\": Token Bearer secret123",
        RuleSet::ALL,
        "x-api-key: ***",
    );
}

#[test]
fn empty_wrapper_quoted_auth_header_does_not_suppress_legacy_complement() {
    for (text, want) in [
        (
            "\"Authorization: \"Basic secret123",
            "\"Authorization: \"Basic ***",
        ),
        (
            "\"Proxy-Authorization: \"Basic secret123",
            "\"Proxy-Authorization: \"Basic ***",
        ),
        (
            "\"proxy_authorization: \"Basic secret123",
            "\"proxy_authorization: \"Basic ***",
        ),
        (
            "\"Authorization= \"Basic secret123",
            "\"Authorization= \"Basic ***",
        ),
        (
            "\\\"Authorization: \\\"Basic secret123",
            "\\\"Authorization: \\\"Basic ***",
        ),
        (
            "'Authorization: 'Basic secret123",
            "'Authorization: 'Basic ***",
        ),
    ] {
        for rules in [
            RuleSet::ALL,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
        ] {
            let out = scrub(text, rules);
            assert!(!out.contains("secret123"), "{rules:?} on {text:?}: {out:?}");
            assert_fixed_point(text, rules, want);
        }
    }

    // Under `RuleSet::ALL`, the non-empty quoted API-key value with a
    // glued suffix fails closed whole.
    let nested_api_key = "x-api-key: \"Authorization: \"Basic secret123";
    assert_fixed_point(nested_api_key, RuleSet::ALL, "x-api-key: ***");
    assert_fixed_point(
        nested_api_key,
        RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
        "x-api-key: \"Authorization: \"Basic ***",
    );

    // Empty wrapper-quoted header strings with no credential after the
    // closing quote remain unchanged.
    for unchanged in [
        r#"{"msg": "Authorization: "}"#,
        r#"{"msg": "Authorization: "} Basic secret123"#,
    ] {
        for rules in [
            RuleSet::ALL,
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
        ] {
            assert_fixed_point(unchanged, rules, unchanged);
        }
    }
}

#[test]
fn nested_embedded_oauth_quoted_values_preserve_subframe_and_sibling() {
    for (text, want) in [
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"raw-secret\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"raw-secret\\\"\\\\\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\\\\\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\\\\\"b\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\\\\\\\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"failed access_token=\\\"raw-secret\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"failed access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\", \\\"sibling\\\": \\\"safe\\\", \\\"c\\\": \\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\"b\\\" top-secret\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"top-secret\\\" status=200\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\" status=200\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\"&secret2=\\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\", status=200, c=\\\"top-secret\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"access_token=\\\"a\\\" status=200 top-secret\\\"\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"access_token=\\\"***\\\"\", \"next\": \"safe\"}"}"#,
        ),
    ] {
        for rules in [RuleSet::OAUTH_TOKENS, RuleSet::ALL] {
            assert_fixed_point(text, rules, want);
        }
    }
}

#[test]
fn allowlist_companion_spans_keep_merge_order_and_subtract_exempt_regions() {
    let rules =
        RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED | RuleSet::AUTH_HEADERS_STRICT;
    let text = "Authorization: Bearer ::401::,::";
    let mut allow = allowlist(text, &[], &["::401::,::"]);
    let spans = rules.spans_with_allowlist(
        text,
        Some(&mut allow),
        PreservedAnchors::default(),
        false,
        false,
    );
    assert_eq!(spans.auth_companion, vec![(22, 32), (22, 29)]);
    assert!(
        spans
            .auth_companion
            .windows(2)
            .all(|window| merge_span_cmp(window[0], window[1]).is_lt())
    );
    let mut companion_index = 0usize;
    for &span in &spans.spans {
        if spans.auth_companion.get(companion_index) == Some(&span) {
            companion_index += 1;
        }
    }
    assert_eq!(companion_index, spans.auth_companion.len());

    let text = "Authorization: CustomScheme public-a, secret-b, public-c";
    let mut allow = allowlist(text, &[], &["CustomScheme public-", "public-"]);
    let spans = rules.spans_with_allowlist(
        text,
        Some(&mut allow),
        PreservedAnchors::default(),
        false,
        false,
    );
    assert_eq!(spans.exempt_regions, vec![(15, 36), (48, 56)]);
    assert_eq!(spans.auth_companion, vec![(38, 48)]);
    assert_provenance_is_ordered_subset(&spans);

    let text = "Authorization: AbcdefGhijKlmnop public-a, secret-b";
    let mut allow = allowlist(text, &[], &["AbcdefGhijKlmnop public-"]);
    let spans = rules.spans_with_allowlist(
        text,
        Some(&mut allow),
        PreservedAnchors::default(),
        false,
        false,
    );
    assert_eq!(spans.spans, vec![(42, 50)]);
    assert_eq!(spans.auth_companion, vec![(42, 50)]);
    assert_eq!(spans.strict_auth, vec![(42, 50)]);
    assert_provenance_is_ordered_subset(&spans);
}

fn assert_provenance_is_ordered_subset(spans: &RuleSpans) {
    for lineage in [
        &spans.strict_auth,
        &spans.auth_companion,
        &spans.api_key_owner,
        &spans.api_key_query_fallback,
        &spans.anchor_aware,
        &spans.quoted_containers,
    ] {
        assert!(
            lineage
                .windows(2)
                .all(|window| merge_span_cmp(window[0], window[1]).is_lt()),
            "provenance list is not strictly ordered: {lineage:?}"
        );
        let mut index = 0usize;
        for &span in &spans.spans {
            if lineage.get(index) == Some(&span) {
                index += 1;
            }
        }
        assert_eq!(
            index,
            lineage.len(),
            "provenance {lineage:?} is not an ordered subset of {:?}",
            spans.spans
        );
    }
}

#[test]
fn frame_ownership_masks_glued_adjacent_wrappers_in_every_owning_lane() {
    let auth = "\"Authorization: \"CustomScheme SECRETALPHA123\"";
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
    ] {
        assert_fixed_point(auth, rules, "\"Authorization: \"CustomScheme ***\"");
        assert_eq!(rules.spans(auth), vec![(30, 44)]);
    }
    for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
        assert_fixed_point(auth, rules, "\"Authorization: ***\"");
        assert_eq!(rules.spans(auth), vec![(16, 44)]);
    }
    let basic = "\"Authorization: \"Basic SECRETALPHA123\"";
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::AUTH_HEADERS_STRICT,
        RuleSet::ALL,
    ] {
        assert_fixed_point(basic, rules, "\"Authorization: \"Basic ***\"");
        assert_eq!(rules.spans(basic), vec![(23, 37)]);
    }
    let x_auth = "\"X-Authorization: \"CustomScheme SECRETALPHA123\"";
    for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS, RuleSet::ALL] {
        assert_fixed_point(x_auth, rules, "\"X-Authorization: \"CustomScheme ***\"");
        assert_eq!(rules.spans(x_auth), vec![(32, 46)]);
    }
    for rules in [RuleSet::AUTH_HEADERS_EXTENDED, RuleSet::AUTH_HEADERS_STRICT] {
        assert_unchanged(x_auth, rules);
    }
    for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
        assert_fixed_point(
            "\"Authorization: \"CustomScheme SECRETALPHA123\"",
            rules,
            "\"Authorization: ***\"",
        );
    }
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::AUTH_HEADERS_STRICT,
        RuleSet::ALL,
    ] {
        assert_unchanged("{\"msg\": \"Authorization: \"}", rules);
        assert_unchanged("{\"msg\": \"Authorization: \"} Basic secret123", rules);
    }
}

#[test]
fn frame_ownership_masks_plain_wrapper_escaped_value_quotes() {
    let auth = "{\"msg\": \"Authorization: \\\"CustomScheme SECRET123\\\"\"}";
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
    ] {
        assert_fixed_point(
            auth,
            rules,
            "{\"msg\": \"Authorization: \\\"CustomScheme ***\\\"\"}",
        );
        assert_eq!(rules.spans(auth), vec![(39, 48)]);
    }
    for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
        assert_fixed_point(auth, rules, "{\"msg\": \"Authorization: \\\"***\\\"\"}");
        assert_eq!(rules.spans(auth), vec![(26, 48)]);
    }
    let x_auth = "{\"msg\": \"X-Authorization: \\\"CustomScheme SECRET123\\\"\"}";
    for rules in [RuleSet::DEFAULT, RuleSet::AUTH_HEADERS, RuleSet::ALL] {
        assert_fixed_point(
            x_auth,
            rules,
            "{\"msg\": \"X-Authorization: \\\"CustomScheme ***\\\"\"}",
        );
        assert_eq!(rules.spans(x_auth), vec![(41, 50)]);
    }
    for rules in [RuleSet::AUTH_HEADERS_EXTENDED, RuleSet::AUTH_HEADERS_STRICT] {
        assert_unchanged(x_auth, rules);
    }
    let canonical = "{\"msg\": \"Authorization: CustomScheme SECRET123\"}";
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
    ] {
        assert_fixed_point(
            canonical,
            rules,
            "{\"msg\": \"Authorization: CustomScheme ***\"}",
        );
        assert_eq!(rules.spans(canonical), vec![(37, 46)]);
    }
    for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
        assert_fixed_point(canonical, rules, "{\"msg\": \"Authorization: ***\"}");
        assert_eq!(rules.spans(canonical), vec![(24, 46)]);
    }
    // Known escaped-wrapper frames are reconciled: extended now masks,
    // and strict preserves the escaped opener and scheme.
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::AUTH_HEADERS_STRICT,
        RuleSet::ALL,
    ] {
        assert_fixed_point(
            "{\"msg\": \"Authorization: \\\"Bearer SECRET123\\\"\"}",
            rules,
            "{\"msg\": \"Authorization: \\\"Bearer ***\"}",
        );
    }
}
