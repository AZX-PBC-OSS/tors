use super::*;

#[test]
fn non_strict_unknown_scheme_arm_applies_scheme_eligibility_and_structural_proof() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            ("Authorization: SSWS tok123", "Authorization: SSWS ***"),
            (
                "Authorization: CustomScheme tok123",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: Custom! tok123",
                "Authorization: Custom! ***",
            ),
            ("Authorization: vapid tok123", "Authorization: vapid ***"),
            ("Authorization: hawk tok123", "Authorization: hawk ***"),
            ("Authorization: hAwK tok123", "Authorization: hAwK ***"),
            (
                "Authorization: AWS4-HMAC-SHA256 tok123",
                "Authorization: AWS4-HMAC-SHA256 ***",
            ),
            (
                "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
                "Authorization: aws4-hmac-sha256 ***",
            ),
            ("Authorization: OAuth2 tok123", "Authorization: OAuth2 ***"),
            ("Authorization: oauth2 tok123", "Authorization: oauth2 ***"),
            (
                "Authorization: X-Auth2 tok123",
                "Authorization: X-Auth2 ***",
            ),
            (
                "Authorization: x-auth2 tok123",
                "Authorization: x-auth2 ***",
            ),
            (
                "Authorization: myAuthScheme tok123",
                "Authorization: myAuthScheme ***",
            ),
            (
                "Authorization: CustomScheme token=secret",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme token=secret status=200",
                "Authorization: CustomScheme *** status=200",
            ),
            (
                "Authorization: CustomScheme k1, k2",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme k1, k2 request_id=abc",
                "Authorization: CustomScheme *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme k1, status=200 request_id=abc",
                "Authorization: CustomScheme *** request_id=abc",
            ),
            (
                "Authorization: CustomScheme \"secret\"",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme \"k1\", \"k2\"",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme Bearer SECRETMARK42",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: SSWS tok123 :: 401",
                "Authorization: SSWS *** :: 401",
            ),
            (
                "Authorization: CustomScheme tok123 db connection dropped",
                "Authorization: CustomScheme *** db connection dropped",
            ),
            (
                "Authorization: CustomScheme tok123 db connection dropped status=200",
                "Authorization: CustomScheme *** db connection dropped status=200",
            ),
            (
                "Authorization: CustomScheme dXNlcjpwYXNz==",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization=SSWS tok123&next=1",
                "Authorization=SSWS ***&next=1",
            ),
            (
                "?authorization=SSWS tok123&next=1",
                "?authorization=SSWS ***&next=1",
            ),
            (
                "curl -H 'Proxy-Authorization: CustomScheme k1, k2' https://x",
                "curl -H 'Proxy-Authorization: CustomScheme ***' https://x",
            ),
            (
                "{\"authorization\": [\"SSWS tok123\", \"CustomScheme k1, k2\", \"SSWS ***\"]}",
                "{\"authorization\": [\"SSWS ***\", \"CustomScheme ***\", \"SSWS ***\"]}",
            ),
            (
                "{\"authorization\": [\"CustomScheme \\\"secret\\\"\"]}",
                "{\"authorization\": [\"CustomScheme ***\"]}",
            ),
            (
                "Authorization: sk-proj-abc123 tok123",
                "Authorization: sk-proj-abc123 ***",
            ),
            (
                "Authorization: CustomSchemeSignature tok123",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomSchemeSignature token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomSchemeSignature token=secret status=200",
                "Authorization: *** status=200",
            ),
            (
                "Authorization: CustomSchemeSignature tok123 :: 401",
                "Authorization: *** :: 401",
            ),
            (
                "Authorization: AbcdefGhijKlmnop status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: AbCdEfGhIjKlMnOp status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: aBcDeFgHiJkLmNoP status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: AbcdefGhijKlmnop token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: F47AC10B-58CC-4372-A567-0E02B2C3D479 status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: SharedAccessSignature sr=ns&sig=SECRET",
                "Authorization: ***",
            ),
            (
                "Authorization: X-Custom-Auth-v2 tok123",
                "Authorization: ***",
            ),
            (
                "Authorization: x-custom-auth-v2 tok123",
                "Authorization: ***",
            ),
            (
                "Authorization: CustomAuthSchemeV2 token=secret",
                "Authorization: ***",
            ),
            (
                "Authorization: AKIAIOSFODNN7EXAMPLE status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: abcdefghijklmnop1234 status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: TOKEN_ABC_12345678 status=200",
                "Authorization: ***",
            ),
            (
                "Authorization: AbcdefGhijKlmnop ***",
                "Authorization: *** ***",
            ),
            (
                "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
                "Authorization: *** Bearer~2cfeea2142b1",
            ),
            (
                "?authorization=AbcdefGhijKlmnop status=200&next=1",
                "?authorization=***&next=1",
            ),
            (
                "Authorization=AbcdefGhijKlmnop status=200&next=1",
                "Authorization=***&next=1",
            ),
            (
                "Authorization: \"AbcdefGhijKlmnop status=200\"",
                "Authorization: \"***\"",
            ),
            (
                "curl -H 'Authorization: AbcdefGhijKlmnop status=200' https://x",
                "curl -H 'Authorization: ***' https://x",
            ),
            (
                "{\"Authorization\": \"AbcdefGhijKlmnop status=200\"}",
                "{\"Authorization\": \"***\"}",
            ),
            (
                "{\"authorization\": [\"AbcdefGhijKlmnop status=200\"]}",
                "{\"authorization\": [\"***\"]}",
            ),
            (
                "{\"authorization\": [\"AbcdefGhijKlmnop ***\"]}",
                "{\"authorization\": [\"*** ***\"]}",
            ),
            (
                "{\"authorization\": [\"AbcdefGhijKlmnop Bearer~2cfeea2142b1\"]}",
                "{\"authorization\": [\"*** Bearer~2cfeea2142b1\"]}",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for benign in [
            "Authorization: SSWS unable to authenticate",
            "Authorization: CustomScheme secretword",
            "Authorization: SSWS ***",
            "Authorization: -----BEGIN secret123",
            "Authorization: -----BEGIN CERTIFICATE-----\nsecret",
            "?authorization=unable to&next=1",
            "{\"Authorization\": \"unable to authenticate\"}",
            "{\"Authorization\": \"HTTP 401 Unauthorized\"}",
        ] {
            assert_unchanged(benign, rules);
        }
        for (text, want, canaries) in [
            (
                "Authorization: AbcdefGhijKlmnop token=SECRETMARK42",
                "Authorization: ***",
                &["AbcdefGhijKlmnop", "SECRETMARK42"][..],
            ),
            (
                "Authorization: CustomSchemeSignature token=SECRETMARK42 status=200",
                "Authorization: *** status=200",
                &["CustomSchemeSignature", "SECRETMARK42"][..],
            ),
            (
                "Authorization: SharedAccessSignature sr=ns&sig=SECRETMARK42",
                "Authorization: ***",
                &["SharedAccessSignature", "SECRETMARK42"][..],
            ),
            (
                "{\"Authorization\": \"AbcdefGhijKlmnop token=SECRETMARK42\"}",
                "{\"Authorization\": \"***\"}",
                &["AbcdefGhijKlmnop", "SECRETMARK42"][..],
            ),
        ] {
            assert_fixed_point(text, rules, want);
            for canary in canaries {
                assert!(!want.contains(canary), "{rules:?} leaked {canary}");
            }
        }
    }
    assert_fixed_point(
        "Authorization: CustomScheme \"unclosed SECRETMARK42\nnext=ok",
        RuleSet::DEFAULT,
        "Authorization: CustomScheme ***\nnext=ok",
    );
    assert_fixed_point(
        "Authorization: CustomScheme public-a, ***",
        RuleSet::DEFAULT,
        "Authorization: CustomScheme ***",
    );
    for (text, want) in [
        (
            "Authorization: opaque_tok_with_digit_123456 :: 401",
            "Authorization: *** :: 401",
        ),
        (
            "Authorization: AbcdefGhijKlmnop :: 401",
            "Authorization: *** :: 401",
        ),
        (
            "Authorization: abcdefghijklmnop1234, status=200",
            "Authorization: ***, status=200",
        ),
        (
            r"Authorization: abcdefghijklmnop1234\nHost: example",
            r"Authorization: ***\nHost: example",
        ),
    ] {
        assert_fixed_point(text, RuleSet::AUTH_HEADERS_EXTENDED, want);
    }
    for text in [
        "Authorization: opaque_tok_with_digit_123456 :: 401",
        "Authorization: AbcdefGhijKlmnop :: 401",
    ] {
        assert_unchanged(text, RuleSet::DEFAULT);
    }
    assert_fixed_point(
        "Authorization: sk-proj-abc123 tok123",
        RuleSet::DEFAULT,
        "Authorization: sk-proj-abc123 ***",
    );
    for (text, want) in [
        ("Authorization: SSWS tok123", "Authorization: ***"),
        ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
        (
            "Authorization: CustomSchemeSignature token=secret",
            "Authorization: ***",
        ),
        (
            "Authorization: AbcdefGhijKlmnop status=200",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomSchemeSignature token=secret status=200",
            "Authorization: *** status=200",
        ),
        (
            "Authorization: CustomSchemeSignature tok123 :: 401",
            "Authorization: ***",
        ),
        (
            "Authorization: AWS4-HMAC-SHA256 tok123",
            "Authorization: AWS4-HMAC-SHA256 ***",
        ),
        (
            "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
            "Authorization: aws4-hmac-sha256 ***",
        ),
        (
            "{\"Authorization\": \"Unsupported token expired 401\"}",
            "{\"Authorization\": \"***\"}",
        ),
    ] {
        assert_fixed_point(text, RuleSet::ALL, want);
    }
}

#[test]
fn legacy_unknown_scheme_anchors_respect_quoted_value_frames() {
    for rules in [RuleSet::AUTH_HEADERS, RuleSet::DEFAULT] {
        for (text, want) in [
            (
                r#"Authorization: ""Authorization": "BearerBearer ""#,
                r#"Authorization: ***""#,
            ),
            (
                r#"Authorization: ""Authorization": "BearerBearer "Authorization": "SECRETALPHA123""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: ""Authorization": "CustomScheme ""#,
                r#"Authorization: ***""#,
            ),
            (
                r#"Authorization: ""Authorization": "CustomScheme "Authorization": "SECRETALPHA123""#,
                "Authorization: ***",
            ),
        ] {
            let got = scrub(text, rules);
            assert_eq!(got, want, "{rules:?} on {text:?}");
            assert!(
                !got.contains("SECRETALPHA123"),
                "{rules:?} exposed canary on {text:?}: {got:?}"
            );
            assert_fixed_point(text, rules, want);
        }
    }
    for (text, want) in [
        (
            r#"Authorization: ""Authorization": "CustomScheme tok123""#,
            r#"Authorization: ""Authorization": "CustomScheme ***""#,
        ),
        (
            r#"Authorization: ""Authorization": "BearerBearer tok123""#,
            r#"Authorization: ""Authorization": "BearerBearer ***""#,
        ),
    ] {
        for rules in [
            RuleSet::AUTH_HEADERS,
            RuleSet::AUTH_HEADERS_EXTENDED,
            RuleSet::DEFAULT,
        ] {
            let got = scrub(text, rules);
            assert_eq!(got, want, "{rules:?} on {text:?}");
            assert_fixed_point(text, rules, want);
        }
    }
    for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
        for (text, want) in [
            (
                r#"Authorization: ""Authorization": "BearerBearer ""#,
                r#"Authorization: ***""#,
            ),
            (
                r#"Authorization: ""Authorization": "BearerBearer "Authorization": "SECRETALPHA123""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: ""Authorization": "CustomScheme ""#,
                r#"Authorization: ***""#,
            ),
            (
                r#"Authorization: ""Authorization": "CustomScheme "Authorization": "SECRETALPHA123""#,
                "Authorization: ***",
            ),
        ] {
            let got = scrub(text, rules);
            assert_eq!(got, want, "{rules:?} on {text:?}");
            assert!(
                !got.contains("SECRETALPHA123"),
                "{rules:?} exposed canary on {text:?}: {got:?}"
            );
        }
    }
}

#[test]
fn non_strict_unknown_scheme_nested_known_scheme_requires_credential_proof() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        assert_unchanged("Authorization: Unsupported token expired 401", rules);
        assert_fixed_point(
            "Authorization: CustomScheme Bearer SECRETMARK42",
            rules,
            "Authorization: CustomScheme ***",
        );
    }
}

#[test]
fn non_strict_unknown_scheme_masks_json_nested_quoted_array_credentials() {
    let text = r#"{"payload": "{\"authorization\": [\"CustomScheme \\\"secret\\\"\"]}"}"#;
    let want = r#"{"payload": "{\"authorization\": [\"CustomScheme ***\"]}"}"#;
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        assert_fixed_point(text, rules, want);
    }
}

#[test]
fn non_strict_unknown_scheme_masks_glued_redaction_prefixes() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        assert_fixed_point(
            "Authorization: SSWS ***secret",
            rules,
            "Authorization: SSWS ***",
        );
    }
    assert_fixed_point(
        "Authorization: Bearer X-Authorization: SSWS ***secret",
        RuleSet::DEFAULT,
        "Authorization: Bearer X-Authorization: SSWS ***",
    );
}

#[test]
fn non_strict_unknown_scheme_does_not_trust_preserved_credential_prefixes() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for preserved in ["***", "Bearer~2cfeea2142b1"] {
            for (suffix, serialized_suffix) in [
                ("SECRETALPHA123", "SECRETALPHA123"),
                ("\"SECRETALPHA123\"", "\\\"SECRETALPHA123\\\""),
                ("Bearer SECRETALPHA123", "Bearer SECRETALPHA123"),
            ] {
                let text = format!("Authorization: SSWS {preserved} {suffix}");
                assert_fixed_point(&text, rules, "Authorization: SSWS ***");
                let text =
                    format!(r#"{{"authorization": ["SSWS {preserved} {serialized_suffix}"]}}"#);
                assert_fixed_point(&text, rules, r#"{"authorization": ["SSWS ***"]}"#);
            }
            let text = format!("?authorization=SSWS {preserved} SECRETALPHA123&next=1");
            assert_fixed_point(&text, rules, "?authorization=SSWS ***&next=1");
        }
    }
}

#[test]
fn non_strict_unknown_scheme_rescans_suffix_after_preserved_prefix() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                "Authorization: *** AbcdefGhijKlmnop SECRETMARK42",
                "Authorization: *** ***",
            ),
            (
                r#"Authorization: *** CustomScheme token="SECRETMARK42""#,
                "Authorization: *** CustomScheme ***",
            ),
            (
                "Authorization: Bearer~2cfeea2142b1 AbcdefGhijKlmnop SECRETMARK42",
                "Authorization: Bearer~2cfeea2142b1 ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
            assert_eq!(
                scrub_log_text_once(text, rules).as_ref(),
                want,
                "one-shot: {rules:?} on {text:?}"
            );
            assert!(
                !scrub(text, rules).contains("SECRETMARK42"),
                "{rules:?} exposed canary on {text:?}"
            );
        }
    }
    let text = "Authorization: AKIAIOSFODNN7EXAMPLE SSWS SECRETMARK42";
    assert_eq!(
        scrub_log_text_once(text, RuleSet::DEFAULT).as_ref(),
        "Authorization: *** SSWS SECRETMARK42"
    );
    assert_fixed_point(text, RuleSet::DEFAULT, "Authorization: *** SSWS ***");
    assert!(!scrub(text, RuleSet::DEFAULT).contains("SECRETMARK42"));
}

#[test]
fn non_strict_unknown_scheme_does_not_trust_a_glued_correlation_prefix() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        assert_fixed_point(
            "Authorization: Bearer~2cfeea2142b1secret tok123",
            rules,
            "Authorization: ***",
        );
        assert_fixed_point(
            r#"{"authorization": ["Bearer~2cfeea2142b1secret tok123"]}"#,
            rules,
            r#"{"authorization": ["***"]}"#,
        );
    }
}

#[test]
fn non_strict_unknown_scheme_single_token_proof_does_not_outrun_its_span() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                "Authorization: CustomScheme tok\"SECRETMARK42",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme tok)SECRETMARK42",
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme Bearer tok\"SECRETMARK42",
                "Authorization: CustomScheme ***",
            ),
            (
                "?authorization=CustomScheme tok\"a\"SECRETMARK42&next=1",
                "?authorization=CustomScheme ***&next=1",
            ),
        ] {
            assert_fixed_point(text, rules, want);
            assert_eq!(scrub_log_text_once(text, rules).as_ref(), want);
            assert!(!scrub(text, rules).contains("SECRETMARK42"));
        }
    }
}

#[test]
fn non_strict_unknown_scheme_accepts_unambiguous_tchar_punctuation() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for scheme in [
            "custom_scheme",
            "custom.scheme",
            "custom+scheme",
            "custom~scheme",
        ] {
            let text = format!("Authorization: {scheme} tok123");
            let want = format!("Authorization: {scheme} ***");
            assert_fixed_point(&text, rules, &want);
            assert_eq!(scrub_log_text_once(&text, rules).as_ref(), want);
            assert_fixed_point(
                &format!("?authorization={scheme} tok123&next=1"),
                rules,
                &format!("?authorization={scheme} ***&next=1"),
            );
            assert_fixed_point(
                &format!("{{\"authorization\": [\"{scheme} tok123\"]}}"),
                rules,
                &format!("{{\"authorization\": [\"{scheme} ***\"]}}"),
            );
        }
    }
}

#[test]
fn non_strict_unknown_scheme_opaque_punctuation_does_not_leave_a_second_credential() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for scheme in ["opaque_tok_with_digit_123456", "TOKEN_ABC_12345678"] {
            let text = format!("Authorization: {scheme} tok123");
            assert_fixed_point(&text, rules, "Authorization: ***");
            assert_eq!(
                scrub_log_text_once(&text, rules).as_ref(),
                "Authorization: ***"
            );
            assert_fixed_point(
                &format!("?authorization={scheme} tok123&next=1"),
                rules,
                "?authorization=***&next=1",
            );
            assert_fixed_point(
                &format!("{{\"authorization\": [\"{scheme} tok123\"]}}"),
                rules,
                "{\"authorization\": [\"***\"]}",
            );
        }
    }
}

#[test]
fn non_strict_unknown_scheme_arm_fails_closed_ambiguous_opaque_candidates() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for text in [
            "Authorization: AbCdEfGhIjKlMnOp status=200",
            "Authorization: aBcDeFgHiJkLmNoP status=200",
            "Authorization: AbcdefGhijKlmnop status=200",
            "Authorization: F47AC10B-58CC-4372-A567-0E02B2C3D479 status=200",
            "Authorization: CustomSchemeSignature token=secret",
            "Authorization: SharedAccessSignature sr=ns&sig=SECRET",
        ] {
            assert_fixed_point(text, rules, "Authorization: ***");
            assert!(!scrub(text, rules).contains("status=200"));
            assert!(!scrub(text, rules).contains("token=secret"));
            assert!(!scrub(text, rules).contains("sig=SECRET"));
        }
        assert_fixed_point(
            "Authorization: CustomSchemeSignature token=secret status=200",
            rules,
            "Authorization: *** status=200",
        );
        assert_fixed_point(
            "Authorization: CustomSchemeSignature tok123 :: 401",
            rules,
            "Authorization: *** :: 401",
        );
        assert_fixed_point(
            "Authorization: AbcdefGhijKlmnop ***",
            rules,
            "Authorization: *** ***",
        );
        assert_fixed_point(
            "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
            rules,
            "Authorization: *** Bearer~2cfeea2142b1",
        );
        for preserved in ["***", "Bearer~2cfeea2142b1"] {
            for (suffix, serialized_suffix) in [
                ("SECRETALPHA123", "SECRETALPHA123"),
                ("\"SECRETALPHA123\"", "\\\"SECRETALPHA123\\\""),
                ("Bearer SECRETALPHA123", "Bearer SECRETALPHA123"),
            ] {
                let text = format!("Authorization: AbcdefGhijKlmnop {preserved} {suffix}");
                assert_fixed_point(&text, rules, "Authorization: ***");
                let text = format!(
                    r#"{{"authorization": ["opaque_tok_with_digit_123456 {preserved} {serialized_suffix}"]}}"#
                );
                assert_fixed_point(&text, rules, r#"{"authorization": ["***"]}"#);
            }
        }
    }
    for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
        assert_fixed_point(
            "Authorization: CustomSchemeSignature token=secret",
            rules,
            "Authorization: ***",
        );
        assert_fixed_point(
            "Authorization: AbcdefGhijKlmnop status=200",
            rules,
            "Authorization: ***",
        );
        assert_fixed_point(
            "Authorization: CustomSchemeSignature token=secret status=200",
            rules,
            "Authorization: *** status=200",
        );
        assert_fixed_point(
            "Authorization: AbcdefGhijKlmnop ***",
            rules,
            "Authorization: ***",
        );
    }
}

#[test]
fn non_strict_unknown_scheme_lanes_stay_monotonic() {
    fn spans_cover(upper: &[(usize, usize)], lower: &[(usize, usize)]) -> bool {
        let mut merged: Vec<(usize, usize)> = Vec::new();
        let mut sorted = upper.to_vec();
        sorted.sort_unstable();
        for (start, end) in sorted {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        lower.iter().all(|&(start, end)| {
            merged
                .iter()
                .any(|&(upper_start, upper_end)| upper_start <= start && end <= upper_end)
        })
    }
    for text in [
        "Authorization: SSWS tok123",
        "Authorization: CustomScheme k1, k2",
        "Authorization: CustomScheme token=secret status=200",
        "Authorization: CustomScheme \"secret\"",
        "Authorization: AWS4-HMAC-SHA256 tok123",
        "Authorization: aws4-hmac-sha256 Credential=a, Signature=b",
        "Authorization: OAuth2 tok123",
        "Authorization: X-Auth2 tok123",
        "Authorization: AbcdefGhijKlmnop status=200",
        "Authorization: CustomSchemeSignature token=secret status=200",
        "Authorization: CustomSchemeSignature tok123 :: 401",
        "Authorization: AbcdefGhijKlmnop ***",
        "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1",
        "?authorization=AbcdefGhijKlmnop status=200&next=1",
        "{\"authorization\": [\"AbcdefGhijKlmnop status=200\"]}",
        "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret",
    ] {
        let basic = RuleSet::AUTH_HEADERS.spans(text);
        let extended = (RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED).spans(text);
        let strict = (RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT).spans(text);
        let all = RuleSet::ALL.spans(text);
        assert!(
            spans_cover(&extended, &basic),
            "extended unmasked basic on {text:?}: {basic:?} -> {extended:?}"
        );
        assert!(
            spans_cover(&strict, &extended),
            "strict unmasked extended on {text:?}: {extended:?} -> {strict:?}"
        );
        assert!(
            spans_cover(&all, &strict),
            "all unmasked strict on {text:?}: {strict:?} -> {all:?}"
        );
    }
}

#[test]
fn non_strict_unknown_scheme_arm_keeps_cross_lane_anchors_and_strict_subsumption() {
    assert_fixed_point(
        "X-Authorization: SSWS tok123",
        RuleSet::DEFAULT,
        "X-Authorization: SSWS ***",
    );
    assert_fixed_point(
        "X-Authorization: SSWS tok123",
        RuleSet::ALL,
        "X-Authorization: SSWS ***",
    );
    assert_fixed_point(
        "X-Authorization: AbcdefGhijKlmnop status=200",
        RuleSet::DEFAULT,
        "X-Authorization: ***",
    );
    assert_fixed_point(
        "X-Authorization: AbcdefGhijKlmnop status=200",
        RuleSet::ALL,
        "X-Authorization: ***",
    );
    assert_fixed_point(
        "Authorization: Bearer X-Authorization: SSWS tok123",
        RuleSet::DEFAULT,
        "Authorization: Bearer X-Authorization: SSWS ***",
    );
    assert_fixed_point(
        "Authorization: Bearer X-Authorization: SSWS tok123",
        RuleSet::ALL,
        "Authorization: Bearer ***",
    );
    assert_fixed_point(
        "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret",
        RuleSet::DEFAULT,
        "Authorization: Bearer X-Authorization: ***",
    );
    assert_fixed_point(
        "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret",
        RuleSet::ALL,
        "Authorization: Bearer ***",
    );
    assert_fixed_point(
        "Authorization: CustomScheme X-Authorization: CustomScheme k1, k2",
        RuleSet::ALL,
        "Authorization: ***, ***",
    );
}

#[test]
fn non_strict_unknown_scheme_masks_escaped_tab_credentials() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        assert_fixed_point(
            r"Authorization: SSWS\ttok123",
            rules,
            r"Authorization: SSWS\t***",
        );
        assert_fixed_point(
            r#"{"Authorization": "SSWS\ttok123"}"#,
            rules,
            r#"{"Authorization": "SSWS\t***"}"#,
        );
        assert_unchanged(r"Authorization: SSWS\ntok123", rules);
    }
}

#[test]
fn non_strict_auth_headers_mask_unknown_scheme_credentials_while_preserving_prose() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            ("Authorization: SSWS tok123", "Authorization: SSWS ***"),
            (
                "Authorization: CustomScheme tok123",
                "Authorization: CustomScheme ***",
            ),
            (
                "Proxy-Authorization: SSWS tok123",
                "Proxy-Authorization: SSWS ***",
            ),
            (
                "?authorization=SSWS tok123&next=1",
                "?authorization=SSWS ***&next=1",
            ),
            (
                r#"{"authorization": ["SSWS tok123", "CustomScheme k1, k2"], "user": "ada"}"#,
                r#"{"authorization": ["SSWS ***", "CustomScheme ***"], "user": "ada"}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
        for benign in [
            "authorization: failed",
            "Authorization: unable to authenticate",
            "Bearer expired",
        ] {
            assert_unchanged(benign, rules);
        }
    }
}

#[test]
fn ambiguous_unknown_scheme_quoted_auth_param_masks_whole_value() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                r#"Authorization: CustomSchemeSignature token="SECRETMARK42""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: AbcdefGhijKlmnop token="SECRETMARK42""#,
                "Authorization: ***",
            ),
            (
                "Authorization: CustomSchemeSignature token='SECRETMARK42'",
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomSchemeSignature token=\"SECRETMARK42\""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomSchemeSignature token= "SECRETMARK42""#,
                "Authorization: ***",
            ),
            (
                r#"?authorization=AbcdefGhijKlmnop token="SECRETMARK42"&next=1"#,
                "?authorization=***&next=1",
            ),
            (
                r#"authorization=AbcdefGhijKlmnop token="SECRETMARK42""#,
                "authorization=***",
            ),
        ] {
            let got = scrub(text, rules);
            assert_eq!(got, want, "{rules:?} on {text:?}");
            assert!(
                !got.contains("SECRETMARK42"),
                "{rules:?} exposed canary on {text:?}: {got:?}"
            );
        }
    }
    for rules in [RuleSet::AUTH_HEADERS, RuleSet::DEFAULT] {
        let text = r#"X-Authorization: CustomSchemeSignature token="SECRETMARK42""#;
        let got = scrub(text, rules);
        assert_eq!(got, "X-Authorization: ***", "{rules:?} on {text:?}");
        assert!(
            !got.contains("SECRETMARK42"),
            "{rules:?} exposed canary on {text:?}: {got:?}"
        );
    }
}

#[test]
fn unknown_scheme_quoted_auth_param_amp_chain_masks_second_credential() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::AUTH_HEADERS_STRICT,
    ] {
        for (text, want) in [
            (
                r#"Authorization: SharedAccessSignature sr="ns"&sig="SECRETMARK42""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: AbcdefGhijKlmnop sr="ns"&sig="SECRETMARK42""#,
                "Authorization: ***",
            ),
        ] {
            let got = scrub(text, rules);
            assert_eq!(got, want, "{rules:?} on {text:?}");
            assert!(
                !got.contains("SECRETMARK42"),
                "{rules:?} exposed canary on {text:?}: {got:?}"
            );
        }
    }
    for rules in [RuleSet::AUTH_HEADERS, RuleSet::AUTH_HEADERS_EXTENDED] {
        let text = r#"Authorization: CustomScheme sr="ns"&sig="SECRETMARK42""#;
        let got = scrub(text, rules);
        assert_eq!(
            got, "Authorization: CustomScheme ***",
            "{rules:?} on {text:?}"
        );
        assert!(
            !got.contains("SECRETMARK42"),
            "{rules:?} exposed canary on {text:?}: {got:?}"
        );
    }
}

#[test]
fn ambiguous_unknown_scheme_preserves_chained_markers_and_correlation_tokens() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                "Authorization: AbcdefGhijKlmnop *** ***",
                "Authorization: *** *** ***",
            ),
            (
                "Authorization: AbcdefGhijKlmnop Bearer~2cfeea2142b1 Bearer~2cfeea2142b1",
                "Authorization: *** Bearer~2cfeea2142b1 Bearer~2cfeea2142b1",
            ),
            (
                r#"{"Authorization": "AbcdefGhijKlmnop *** ***"}"#,
                r#"{"Authorization": "*** *** ***"}"#,
            ),
            ("Authorization: SSWS *** ***", "Authorization: SSWS *** ***"),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }
}

#[test]
fn unknown_scheme_quoted_and_comma_list_credentials_preserve_status_diagnostics() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                r#"Authorization: CustomScheme "tok123" :: 401"#,
                "Authorization: CustomScheme *** :: 401",
            ),
            (
                "Authorization: CustomScheme public-a, tok123 :: 401",
                "Authorization: CustomScheme *** :: 401",
            ),
            (
                r#"Authorization: CustomSchemeSignature "tok123" :: 401"#,
                "Authorization: *** :: 401",
            ),
            (
                "Authorization: CustomSchemeSignature public-a, tok123 :: 401",
                "Authorization: *** :: 401",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }
}

#[test]
fn unknown_scheme_status_tails_stop_cleanly_and_fail_closed_on_live_material() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                r#"Authorization: CustomSchemeSignature tok123 "SECRETMARK42""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomSchemeSignature token="tok123" :: 401"#,
                "Authorization: *** :: 401",
            ),
            (
                r#"Authorization: CustomSchemeSignature tok123 :: 401, SECRETMARK42"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomScheme "tok123" :: 999"#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme "tok123" :: 401 "SECRETMARK42""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme "tok123" :: 401, retrying"#,
                "Authorization: CustomScheme *** :: 401, retrying",
            ),
            (
                "Authorization: CustomScheme public-a, tok123 :: 401; retrying",
                "Authorization: CustomScheme *** :: 401; retrying",
            ),
            (
                r#"(Authorization: CustomSchemeSignature "tok123" :: 401)"#,
                "(Authorization: *** :: 401)",
            ),
            (
                r#"Authorization: CustomScheme "tok123 :: 401""#,
                "Authorization: CustomScheme ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }
    for rules in [RuleSet::AUTH_HEADERS_STRICT] {
        for (text, want) in [
            (
                r#"Authorization: CustomScheme "tok123" :: 401"#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: CustomSchemeSignature "tok123" :: 401"#,
                "Authorization: ***",
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }
}

#[test]
fn auth_param_amp_chains_mask_across_known_unknown_and_wrapped_frames() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                r#"Authorization: Digest sr="ns"&sig="SECRETMARK42""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest username="alice" & response="SECRETMARK42""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest sr=ns&sig = "SECRETMARK42""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: Digest sr=ns&sig = "SECRETMARK42" status=200"#,
                "Authorization: Digest *** status=200",
            ),
            (
                r#"Authorization: Digest sr=ns&sig "SECRETMARK42""#,
                "Authorization: Digest ***",
            ),
            (
                r#"Authorization: CustomScheme sr="ns" & sig="SECRETMARK42""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme sr=ns&sig = "SECRETMARK42""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme sr=ns&sig = "SECRETMARK42" status=200"#,
                "Authorization: CustomScheme *** status=200",
            ),
            (
                r#"Authorization: CustomScheme sr="ns" &sig="SECRETMARK42""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"{"msg": "failed Authorization: CustomScheme sr=\"ns\"&sig=\"SECRETMARK42\"", "ok": 1}"#,
                r#"{"msg": "failed Authorization: CustomScheme ***", "ok": 1}"#,
            ),
        ] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(once.as_ref(), want, "one round: {rules:?} on {text:?}");
            let got = scrub(text, rules);
            assert_eq!(got, want, "{rules:?} on {text:?}");
            assert!(
                !got.contains("SECRETMARK42"),
                "{rules:?} exposed canary on {text:?}: {got:?}"
            );
        }
    }
    for (text, rules, want) in [
        (
            r#"Authorization: Digest sr="ns"&sig="SECRETMARK42""#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest ***",
        ),
        (
            r#"Authorization: CustomScheme sr="ns"&sig="SECRETMARK42""#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            r#"Authorization: Digest sr=ns&sig = "SECRETMARK42""#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest ***",
        ),
        (
            r#"Authorization: Digest sr=ns&sig = "SECRETMARK42" status=200"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest *** status=200",
        ),
        (
            r#"Authorization: Digest sr=ns&sig "SECRETMARK42""#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest ***",
        ),
        (
            r#"Authorization=Bearer token="raw-secret"&status=200"#,
            RuleSet::AUTH_HEADERS,
            "Authorization=Bearer ***&status=200",
        ),
        (
            r#"Authorization: Bearer "secret"&tenant=acme"#,
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Bearer ***&tenant=acme",
        ),
        (
            "Authorization: CustomScheme abc&",
            RuleSet::ALL,
            "Authorization: ***&",
        ),
        (
            "Authorization: Digest token=abc&",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest ***",
        ),
        (
            "Authorization: Digest token=abc& next=1",
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: Digest ***",
        ),
        (
            r#"Authorization: CustomScheme sr="ns"&"#,
            RuleSet::AUTH_HEADERS,
            "Authorization: CustomScheme ***&",
        ),
        (
            "Authorization: Bearer Token &mac=TOPSECRET123",
            RuleSet::AUTH_HEADERS,
            "Authorization: Bearer *** &mac=TOPSECRET123",
        ),
    ] {
        assert_eq!(
            scrub_log_text_once(text, rules).as_ref(),
            want,
            "one round: {rules:?} on {text:?}"
        );
        assert_fixed_point(text, rules, want);
    }
}

#[test]
fn preserved_token_chains_guard_mixed_live_material_across_frames() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                "Authorization: AbcdefGhijKlmnop *** SECRETMARK42",
                "Authorization: ***",
            ),
            (
                r#"{"Authorization": "AbcdefGhijKlmnop *** SECRETMARK42"}"#,
                r#"{"Authorization": "***"}"#,
            ),
            (
                r#"{"authorization": ["AbcdefGhijKlmnop *** ***"]}"#,
                r#"{"authorization": ["*** *** ***"]}"#,
            ),
            (
                r#"{"authorization": ["AbcdefGhijKlmnop *** SECRETMARK42"]}"#,
                r#"{"authorization": ["***"]}"#,
            ),
            (
                "Authorization: SSWS *** SECRETMARK42",
                "Authorization: SSWS ***",
            ),
            (
                r"Authorization: AbcdefGhijKlmnop ***\tSECRETALPHA123",
                "Authorization: ***",
            ),
            (
                r"Authorization: SSWS ***\tSECRETALPHA123",
                "Authorization: SSWS ***",
            ),
            (
                r#"{"authorization": ["AbcdefGhijKlmnop ***\tSECRETALPHA123"]}"#,
                r#"{"authorization": ["***"]}"#,
            ),
            (
                r#"{"authorization": ["SSWS ***\tSECRETALPHA123"]}"#,
                r#"{"authorization": ["SSWS ***"]}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
        }
    }
}

#[test]
fn unknown_scheme_eligibility_keeps_strict_and_non_strict_lane_policies() {
    assert_unchanged(
        "Authorization: 123tok tok123 status=200",
        RuleSet::AUTH_HEADERS,
    );
    assert_fixed_point(
        "Authorization: 123tok tok123 status=200",
        RuleSet::AUTH_HEADERS_STRICT,
        "Authorization: *** status=200",
    );
    assert_unchanged(
        "Authorization: 123tok\ttok123 status=200",
        RuleSet::AUTH_HEADERS,
    );
    assert_fixed_point(
        "Authorization: 123tok\ttok123 status=200",
        RuleSet::AUTH_HEADERS_STRICT,
        "Authorization: *** status=200",
    );
    assert_fixed_point(
        r"Authorization: SSWS\ttok123",
        RuleSet::AUTH_HEADERS,
        r"Authorization: SSWS\t***",
    );
    assert_fixed_point(
        r"Authorization: SSWS\ttok123",
        RuleSet::AUTH_HEADERS_STRICT,
        "Authorization: ***",
    );
    for rules in [RuleSet::AUTH_HEADERS, RuleSet::AUTH_HEADERS_EXTENDED] {
        assert_fixed_point(
            r#"{"authorization": ["SSWS\ttok123"]}"#,
            rules,
            r#"{"authorization": ["SSWS\t***"]}"#,
        );
    }
}

#[test]
fn unknown_scheme_logfmt_tails_do_not_hide_live_credentials() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                r#"Authorization: CustomScheme tok123 status=200 "SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme tok123 status=200,"SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme tok123 status=200"SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme tok123 status=&SECRETBETA123",
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme tok123 note=\"alpha\",SECRETMARK42"#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme "tok123" status=200 "SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme token=SECRETMARK42 status=200 "SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomSchemeSignature "tok123" status=200 "SECRETBETA123""#,
                "Authorization: ***",
            ),
            (
                r#"Authorization: SSWS *** status=200 "SECRETBETA123""#,
                "Authorization: SSWS ***",
            ),
            (
                r#"Authorization: AbcdefGhijKlmnop *** status=200 "SECRETBETA123""#,
                "Authorization: ***",
            ),
            (
                r#"{"authorization": ["CustomScheme token=SECRETMARK42 status=200 \"SECRETBETA123\""]}"#,
                r#"{"authorization": ["CustomScheme ***"]}"#,
            ),
            (
                r#"{"authorization": ["SSWS *** status=200 \"SECRETBETA123\""]}"#,
                r#"{"authorization": ["SSWS ***"]}"#,
            ),
            (
                "Authorization: CustomScheme tok123 status=200 request_id=abc",
                "Authorization: CustomScheme *** status=200 request_id=abc",
            ),
            (
                r#"Authorization: CustomScheme tok123 status=200,note="alpha,beta""#,
                r#"Authorization: CustomScheme *** status=200,note="alpha,beta""#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
            let once = scrub_log_text_once(text, rules);
            assert_eq!(once.as_ref(), want, "one round: {rules:?} on {text:?}");
            assert!(
                !once.contains("SECRETBETA123"),
                "{rules:?} exposed a field-hidden credential on {text:?}: {once:?}"
            );
        }
    }
}

#[test]
fn unknown_scheme_preserved_chains_accept_escaped_horizontal_whitespace() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                r"Authorization: AbcdefGhijKlmnop ***\t***",
                r"Authorization: *** ***\t***",
            ),
            (
                r"Authorization: SSWS ***\t***",
                r"Authorization: SSWS ***\t***",
            ),
            (
                r#"{"Authorization": "AbcdefGhijKlmnop ***\t***"}"#,
                r#"{"Authorization": "*** ***\t***"}"#,
            ),
            (
                r#"{"authorization": ["AbcdefGhijKlmnop ***\t***"]}"#,
                r#"{"authorization": ["*** ***\t***"]}"#,
            ),
        ] {
            assert_fixed_point(text, rules, want);
            assert_eq!(
                scrub_log_text_once(text, rules).as_ref(),
                want,
                "one round: {rules:?} on {text:?}"
            );
        }
    }
}

#[test]
fn unknown_scheme_auth_param_suffixes_fail_closed_on_live_credentials() {
    for rules in [
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::DEFAULT,
    ] {
        for (text, want) in [
            (
                r#"Authorization: CustomScheme token=SECRETMARK42 "SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme token="SECRETMARK42" :: 401 "SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme Bearer token=SECRETMARK42 "SECRETBETA123""#,
                "Authorization: CustomScheme ***",
            ),
            (
                "Authorization: CustomScheme token=SECRETMARK42 :: 999",
                "Authorization: CustomScheme ***",
            ),
            (
                r#"Authorization: CustomScheme token="SECRETMARK42" :: 401"#,
                "Authorization: CustomScheme *** :: 401",
            ),
        ] {
            assert_fixed_point(text, rules, want);
            let once = scrub_log_text_once(text, rules);
            assert_eq!(once.as_ref(), want, "one round: {rules:?} on {text:?}");
            assert!(
                !once.contains("SECRETBETA123"),
                "{rules:?} exposed a second credential on {text:?}: {once:?}"
            );
        }
    }
}
