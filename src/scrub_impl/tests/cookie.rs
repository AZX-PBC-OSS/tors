use super::*;

#[test]
fn cookie_headers_mask_entire_values_and_ignore_prose() {
    for (text, want) in [
        ("Cookie: sid=abc; theme=dark", "Cookie: ***"),
        (
            "Set-Cookie: sid=\"abc\"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly",
            "Set-Cookie: ***",
        ),
        ("cookie: __Host-sid=xyz; a=1", "cookie: ***"),
        ("SET-COOKIE: empty=; sid=secret", "SET-COOKIE: ***"),
        ("\"Cookie\": \"sid=abc; b=2\"", "\"Cookie\": \"***\""),
        ("\"set-cookie\": \"sid=abc\"", "\"set-cookie\": \"***\""),
        ("'Cookie': 'sid=abc; b=2'", "'Cookie': '***'"),
        (r#"\"Cookie\": \"sid=abc; b=2\""#, r#"\"Cookie\": \"***\""#),
        (
            r#"\'Set-Cookie\': \'sid=abc; Path=/\'"#,
            r#"\'Set-Cookie\': \'***\'"#,
        ),
        (
            "curl -H 'Cookie: sid=\"abc\"; b=2' https://example.com",
            "curl -H 'Cookie: ***' https://example.com",
        ),
        ("Error('Cookie: sid=abc')", "Error('Cookie: ***')"),
        (
            "Cookie: a=1; b=2\r\nNext-Header: ok",
            "Cookie: ***\r\nNext-Header: ok",
        ),
        (
            r"'Host: a\r\nCookie: sid=abc\r\nUA: b'",
            r"'Host: a\r\nCookie: ***\r\nUA: b'",
        ),
        // JSON and Python-repr structured records preserve the enclosing
        // closing quote and sibling fields (including optional spaces/tabs
        // before `,`/`}`/`]` or pretty-printed newlines), while escaped
        // quotes inside JSON strings stay consumed as part of the cookie value.
        (
            r#"{"msg":"request had cookie: sid=abc","level":"INFO","request_id":"r1"}"#,
            r#"{"msg":"request had cookie: ***","level":"INFO","request_id":"r1"}"#,
        ),
        (
            r#"{"ts":"2026-06-01T00:00:00Z","msg":"inbound headers: Cookie: sid=abc; theme=dark","level":"INFO","request_id":"r1"}"#,
            r#"{"ts":"2026-06-01T00:00:00Z","msg":"inbound headers: Cookie: ***","level":"INFO","request_id":"r1"}"#,
        ),
        (
            r#"{"msg":"Cookie: sid=\"abc\"; theme=dark","level":"INFO"}"#,
            r#"{"msg":"Cookie: ***","level":"INFO"}"#,
        ),
        (
            r#"{"msg":"hdr Cookie: sid=\"abc\"; theme=dark","level":"INFO"}"#,
            r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
        ),
        (
            r#"{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}"#,
            r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
        ),
        (r#"{"msg":"Cookie: sid=abc"}"#, r#"{"msg":"Cookie: ***"}"#),
        (
            r#"{"msg":"req Cookie: sid=abc"}"#,
            r#"{"msg":"req Cookie: ***"}"#,
        ),
        (
            r#"{"msg": "hdr Cookie: sid=abc" }"#,
            r#"{"msg": "hdr Cookie: ***" }"#,
        ),
        (
            r#"{"msg": "hdr Cookie: sid=abc"  ,"level":"INFO"}"#,
            r#"{"msg": "hdr Cookie: ***"  ,"level":"INFO"}"#,
        ),
        (
            "{\n  \"msg\": \"hdr Cookie: sid=abc\"\n}",
            "{\n  \"msg\": \"hdr Cookie: ***\"\n}",
        ),
        (
            "{\r\n  \"msg\": \"hdr Cookie: sid=abc\"  \r\n}",
            "{\r\n  \"msg\": \"hdr Cookie: ***\"  \r\n}",
        ),
        (
            r#"["Cookie: sid=abc", "other"]"#,
            r#"["Cookie: ***", "other"]"#,
        ),
        (
            r#"["req Cookie: sid=abc", "other"]"#,
            r#"["req Cookie: ***", "other"]"#,
        ),
        (r#"["req Cookie: sid=abc"]"#, r#"["req Cookie: ***"]"#),
        (
            "{'msg': 'Cookie: sid=abc', 'level': 'INFO'}",
            "{'msg': 'Cookie: ***', 'level': 'INFO'}",
        ),
        (
            "{'msg': 'req Cookie: sid=abc', 'level': 'INFO'}",
            "{'msg': 'req Cookie: ***', 'level': 'INFO'}",
        ),
        (
            r#"{"msg": "curl -H \"Cookie: sid=abc\" https://api.example.com/v1", "status": 401}"#,
            r#"{"msg": "curl -H \"Cookie: ***\" https://api.example.com/v1", "status": 401}"#,
        ),
        (
            r#"{"msg": "curl -H \'Cookie: sid=abc\' https://api.example.com/v1"}"#,
            r#"{"msg": "curl -H \'Cookie: ***\' https://api.example.com/v1"}"#,
        ),
        (
            r#"\\"Cookie: sid=abc" trailing"#,
            r#"\\"Cookie: ***" trailing"#,
        ),
        (
            r#"{\"msg\":\"Cookie: sid=abc\",\"level\":\"INFO\"}"#,
            r#"{\"msg\":\"Cookie: ***\",\"level\":\"INFO\"}"#,
        ),
        // Raw HTTP headers, bare headers inside double-escaped strings,
        // mid-field space-separated logfmt, and genuinely unterminated bare
        // headers fail closed to EOL/EOF.
        ("Cookie: sid=\"abc\"; theme=dark", "Cookie: ***"),
        ("Cookie: sid=abc; raw=\"unterminated", "Cookie: ***"),
        (r"Cookie: sid=abc\rNext: ok", r"Cookie: ***\rNext: ok"),
        (
            r#"{\"msg\":\"hdr Cookie: sid=abc\",\"level\":\"INFO\"}"#,
            r#"{\"msg\":\"hdr Cookie: ***"#,
        ),
        (
            r#"level=info msg="hdr Cookie: sid=abc" request_id=r1"#,
            r#"level=info msg="hdr Cookie: ***"#,
        ),
    ] {
        let masked = scrub(text, RuleSet::COOKIE_HEADERS);
        assert_eq!(masked, want, "{text:?}");
        // Strict 1-round fixed point and identity borrow on masked output.
        assert!(
            matches!(
                scrub_log_text(&masked, RuleSet::COOKIE_HEADERS),
                Cow::Borrowed(_)
            ),
            "expected identity borrow after masking {text:?} -> {masked:?}"
        );
    }
    // Benign prose, non-cookie header names, and already-masked headers stay untouched.
    for text in [
        "cookie: chocolate chip",
        "No cookie: retrying",
        "baked a cookie: delicious",
        "{\"cookie\": \"enabled\"}",
        "accept_cookie: sid=abc",
        "my-cookie: sid=abc",
        "X-Cookie: sid=abc",
        "X-Set-Cookie: sid=abc",
        "Cookie2: sid=abc",
        "Cookie: ***",
        "Set-Cookie: ***",
        "Cookie:\nsid=abc",
    ] {
        assert!(
            matches!(
                scrub_log_text(text, RuleSet::COOKIE_HEADERS),
                Cow::Borrowed(_)
            ),
            "expected identity borrow for {text:?}"
        );
        assert!(
            LogRule::CookieHeaders.spans(text).is_empty(),
            "expected no spans for {text:?}"
        );
    }
}

#[test]
fn quoted_cookie_commas_stay_inside_repr_serialized_values() {
    let text = r#"'{"msg": "Cookie: theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'"#;
    let expected = r#"'{"msg": "Cookie: ***", "user": "ada"}'"#;
    assert_eq!(scrub_log_text_once(text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);

    let later_text =
        r#"'{"msg": "Cookie: a=\\"1\\", theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'"#;
    assert_eq!(
        scrub_log_text_once(later_text, RuleSet::COOKIE_HEADERS),
        expected
    );
    assert_eq!(scrub(later_text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
}

#[test]
fn quoted_cookie_unclosed_inner_quote_preserves_repr_siblings() {
    // The odd credential backslash run leaves the inner cookie quote open;
    // the enclosing JSON sibling must still terminate the mask.
    let text = format!(
        "'{{\"hdr\": \"Cookie: sid={}raw-secret,{}{}\", \"next\": \"safe\"}}'",
        "\\".repeat(2) + "\"",
        "\\".repeat(38) + "\"",
        "\\".repeat(4),
    );
    let expected = r#"'{"hdr": "Cookie: ***", "next": "safe"}'"#;
    assert_eq!(
        scrub_log_text_once(&text, RuleSet::COOKIE_HEADERS),
        expected
    );
    assert_eq!(scrub(&text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
    assert!(RuleSet::COOKIE_HEADERS.spans(expected).is_empty());
}

#[test]
fn quoted_cookie_high_backslash_runs_preserve_repr_siblings() {
    let text = r#"'{"hdr": "Cookie: sid=\\"raw-secret,\\\\\\\\\\\\\\\\\\"\\\\", "next": "safe"}'"#;
    let expected = r#"'{"hdr": "Cookie: ***", "next": "safe"}'"#;
    assert_eq!(scrub_log_text_once(text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);

    let higher_text = r#"'{"hdr": "Cookie: sid=\\"raw-secret,\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\\"\\\\", "next": "safe"}'"#;
    assert_eq!(
        scrub_log_text_once(higher_text, RuleSet::COOKIE_HEADERS),
        expected
    );
    assert_eq!(scrub(higher_text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(higher_text, RuleSet::ALL), expected);
    assert_eq!(scrub(expected, RuleSet::ALL), expected);
}

#[test]
fn quoted_cookie_trailing_backslashes_preserve_repr_siblings() {
    let text = r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\\\\\"\\\\", "next": "safe"}'}"#;
    let expected = r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#;
    assert_eq!(scrub_log_text_once(text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(text, RuleSet::COOKIE_HEADERS), expected);
    assert_eq!(scrub(expected, RuleSet::COOKIE_HEADERS), expected);
}

#[test]
fn cookie_headers_mask_comma_joined_quoted_values_to_record_boundaries() {
    for (text, want) in [
        ("Cookie: theme=\"dark\", session=SECRETVALUE", "Cookie: ***"),
        (
            "Cookie: theme=\"dark\", session=\"SECRETVALUE\"",
            "Cookie: ***",
        ),
        (
            "Cookie: theme=\"dark\", \"session=SECRETVALUE\"",
            "Cookie: ***",
        ),
        ("Cookie: a=\"1\", b=\"SECRET\", c=SECRET2", "Cookie: ***"),
        ("Cookie: a=\"\", b=SECRET", "Cookie: ***"),
        ("Cookie: a=\"foo', bar\", b=SECRET", "Cookie: ***"),
        ("Cookie: a=\"foo\\\"bar\", b=SECRET", "Cookie: ***"),
        (
            "Cookie: prefs=\"v1\", \"opaque_cookie_val\", session=SECRETVALUE",
            "Cookie: ***",
        ),
        ("Cookie: theme=\"dark\", \"other\"", "Cookie: ***"),
        ("Cookie: theme=\"dark\", status=500", "Cookie: ***"),
        ("Cookie: theme=\"a\\\\\", session=SECRET", "Cookie: ***"),
        ("Cookie: theme=\"a\\\\\", \"other\"", "Cookie: ***"),
        (
            "Cookie: theme=\"dark\", \"user\": \"ada\"",
            "Cookie: ***, \"user\": \"ada\"",
        ),
        (
            "Cookie: theme=\"a\\\\\", \"user\": \"ada\"",
            "Cookie: ***, \"user\": \"ada\"",
        ),
        (
            "Cookie: theme=\"dark\"\r\nHost: example.com",
            "Cookie: ***\r\nHost: example.com",
        ),
        (
            "Cookie: theme=\"a\\\\\"\r\nHost: example.com",
            "Cookie: ***\r\nHost: example.com",
        ),
        ("Cookie: theme=\"dark\"\nNext: ok", "Cookie: ***\nNext: ok"),
        (
            "Set-Cookie: a=\"1\", b=\"SECRET\"; Path=/",
            "Set-Cookie: ***",
        ),
        (
            "{\"msg\": \"hdr Cookie: theme='dark', session=SECRET\", \"user\": \"ada\"}",
            "{\"msg\": \"hdr Cookie: ***\", \"user\": \"ada\"}",
        ),
        (
            "{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}",
            "{'msg': 'hdr Cookie: ***', 'user': 'ada'}",
        ),
        (
            "{'msg': 'hdr Cookie: theme=dark\", session=SECRET', 'next': 'safe'}",
            "{'msg': 'hdr Cookie: ***', 'next': 'safe'}",
        ),
        (
            "{\"msg\": \"hdr Cookie: theme='unclosed\", \"user\": \"ada\"}",
            "{\"msg\": \"hdr Cookie: ***\", \"user\": \"ada\"}",
        ),
        (
            r#"{"payload": "{\"hdr\": \"hdr Cookie: theme=\\\"dark\\\", session=SECRETVALUE\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"hdr Cookie: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"'{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRETVALUE", "next": "safe"}"'"#,
            r#"'{"msg": "hdr Cookie: ***", "next": "safe"}"'"#,
        ),
        (
            r#"'"{\\"msg\\": \\"hdr Cookie: theme=\\\\\\"dark\\\\\\", session=SECRETVALUE\\", \\"next\\": \\"safe\\"}"'"#,
            r#"'"{\\"msg\\": \\"hdr Cookie: ***\\", \\"next\\": \\"safe\\"}"'"#,
        ),
        (
            r#"{"payload": "{\"hdr\": \"hdr Cookie: theme='unclosed, session=SECRETVALUE\", \"next\": \"safe\"}"}"#,
            r#"{"payload": "{\"hdr\": \"hdr Cookie: ***\", \"next\": \"safe\"}"}"#,
        ),
        (
            r#"{"payload": "[\"hdr Cookie: theme=\\\"dark\\\", \\\"user\\\": \\\"ada\\\", session=SECRETVALUE\", \"hdr Cookie: theme=\\\"dark\\\", session=OTHERSECRET\"]}"}"#,
            r#"{"payload": "[\"hdr Cookie: ***\", \"hdr Cookie: ***\"]}"}"#,
        ),
        (
            r#""\"hdr Cookie: theme=\\\"dark\\\", session=SECRETVALUE\"""#,
            r#""\"hdr Cookie: ***\"""#,
        ),
        (
            "[\"req Cookie: sid=abc\", \"other\"]",
            "[\"req Cookie: ***\", \"other\"]",
        ),
        (
            "[\"req Cookie: theme='dark'\", \"other\"]",
            "[\"req Cookie: ***\", \"other\"]",
        ),
        (
            "[\"req Cookie: theme='unclosed\", \"other\"]",
            "[\"req Cookie: ***\", \"other\"]",
        ),
        (
            "[\"req Cookie: name=O'Brien\", \"other\"]",
            "[\"req Cookie: ***\", \"other\"]",
        ),
        (
            "[\"hdr Cookie: sid=foo\\\\\", \"safe\"]",
            "[\"hdr Cookie: ***\", \"safe\"]",
        ),
        (
            "{\"msg\":\"hdr Cookie: sid=abc\\\\\",\"level\":\"INFO\"}",
            "{\"msg\":\"hdr Cookie: ***\",\"level\":\"INFO\"}",
        ),
        (
            "msg=\"hdr Cookie: sid=abc\", status=500",
            "msg=\"hdr Cookie: ***\", status=500",
        ),
        (
            "Cookie: \"theme=dark\", status=500",
            "Cookie: \"***\", status=500",
        ),
        (
            "Error('hdr Cookie: theme=\"dark\"')",
            "Error('hdr Cookie: ***')",
        ),
        ("log(Cookie: theme=\"dark\")", "log(Cookie: ***)"),
        ("Cookie: theme='a\", \"session=SECRETVALUE\"", "Cookie: ***"),
        (
            "msg=\"x\" Cookie: theme='a\", \"session=SECRETVALUE\"",
            "msg=\"x\" Cookie: ***",
        ),
        ("Cookie: sid=abc')secret", "Cookie: ***"),
        ("Cookie: theme=\"dark\")secret", "Cookie: ***"),
        (
            r#"{'payload': '{"msg": "hdr Cookie: theme=\\"dark\\", session=SECRET"#,
            r#"{'payload': '{"msg": "hdr Cookie: ***"#,
        ),
        ("Cookie: theme=\"dark\"; session=SECRETVALUE", "Cookie: ***"),
    ] {
        let masked = scrub(text, RuleSet::COOKIE_HEADERS);
        assert_eq!(masked, want, "{text:?}");
        for marker in ["SECRET", "opaque_cookie_val"] {
            assert!(
                !masked.contains(marker),
                "{marker:?} leaked from {text:?} into {masked:?}"
            );
        }
        let once = scrub_log_text_once(&masked, RuleSet::COOKIE_HEADERS);
        assert_eq!(once.as_ref(), masked, "second pass changed {masked:?}");
        assert!(
            matches!(once, Cow::Borrowed(_)),
            "expected identity borrow after masking {masked:?}"
        );
        assert!(
            RuleSet::COOKIE_HEADERS.spans(&masked).is_empty(),
            "resolved second-pass spans for {masked:?}"
        );
    }
    let handoff = scrub(
        "x-api-key: Cookie: theme=\"dark\", session=SECRETVALUE",
        RuleSet::ALL,
    );
    assert_eq!(handoff, "x-api-key: Cookie: ***");
    assert!(!handoff.contains("SECRET"));
    assert_eq!(
        scrub_log_text_once(&handoff, RuleSet::ALL).as_ref(),
        handoff,
        "handoff must stay a one-round fixed point"
    );
}
