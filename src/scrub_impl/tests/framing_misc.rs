use super::*;

#[test]
fn quote_closer_memo_does_not_reuse_later_scan_for_earlier_start() {
    let sample = r#"xxabc"zzzzzzzzzzzzzzzz"yy"#;
    let frame = AuthValueFrame::Quoted(b'"');
    let mut memo = QuoteCloserMemo::default();
    assert_eq!(memo.find(sample, 10, frame, false), Some(22));
    let fresh = QuoteCloserMemo::default().find(sample, 2, frame, false);
    assert_eq!(fresh, Some(5));
    assert_eq!(memo.find(sample, 2, frame, false), fresh);
}

#[test]
fn following_quoted_key_tail_chains_do_not_overflow_small_stack() {
    let cases = [
        (
            "default_semicolon_quoted_key",
            format!(
                "Authorization: Bearer tok; {}",
                ";\"k\":\"v\", ".repeat(600)
            ),
            RuleSet::ALL,
            "Authorization: Bearer ***",
        ),
        (
            "strict_semicolon_quoted_key",
            format!("Authorization: tok; {}", ";\"k\":\"v\", ".repeat(600)),
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            "api_key_semicolon_quoted_key",
            format!("x-api-key: tok; {}", ";\"k\":\"v\", ".repeat(600)),
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            "escaped_after_comma_quoted_key",
            format!(
                "Authorization: Bearer tok; {}",
                ", ;, \\\"k\\\":\\\"v\\\"".repeat(600)
            ),
            RuleSet::ALL,
            "Authorization: Bearer ***",
        ),
        (
            "whitespace_tail_quoted_key",
            format!(
                "Authorization: Bearer tok; {}",
                " ;\";\"k\":\"v\"".repeat(600)
            ),
            RuleSet::ALL,
            "Authorization: Bearer ***",
        ),
        (
            "semicolon_tail_quoted_key",
            format!(
                "Authorization: Bearer tok; {}",
                ";, \"k\":\"v\"; ".repeat(600)
            ),
            RuleSet::ALL,
            "Authorization: Bearer ***",
        ),
    ];
    let handle = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            for (label, text, rules, prefix) in cases {
                let out = scrub(&text, rules);
                assert!(out.starts_with(prefix), "{label}: {text:?} -> {out:?}");
                assert!(!out.contains("tok"), "{label}: {out:?}");
                assert_eq!(scrub(&out, rules), out, "{label}: not a fixed point");
            }
        })
        .expect("small-stack worker thread");
    handle
        .join()
        .expect("following-key tail chains overflowed the stack");
}

#[test]
fn glued_quoted_auth_headers_do_not_overflow_small_stack() {
    let cases = [
        (
            "strict_empty_quotes",
            "Authorization: \"\"".repeat(1_200),
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            "all_empty_quotes",
            "Authorization: \"\"".repeat(1_200),
            RuleSet::ALL,
            "Authorization: ***",
        ),
        (
            "strict_escaped_empty_quotes",
            "Authorization: \\\"\\\"".repeat(1_200),
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: ***",
        ),
        (
            "api_key_empty_quotes",
            "x-api-key: \"\"".repeat(1_200),
            RuleSet::API_KEY_HEADERS,
            "x-api-key: ***",
        ),
        (
            "strict_nonempty_quotes",
            "Authorization: \"x\"".repeat(1_200),
            RuleSet::AUTH_HEADERS_STRICT,
            "Authorization: \"***\"Authorization: ***\"",
        ),
    ];
    let handle = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            for (label, text, rules, expected) in cases {
                let out = scrub(&text, rules);
                assert_eq!(out, expected, "{label}");
                assert_eq!(scrub(&out, rules), out, "{label}: not a fixed point");
            }
        })
        .expect("small-stack worker thread");
    handle
        .join()
        .expect("glued quoted auth headers overflowed the stack");
}

#[test]
fn redacted_strict_header_chains_do_not_overflow_small_stack() {
    let raw = "Authorization: Bearer abc,".repeat(600) + "Authorization: Bearer \"abc\" tail";
    let expected = "Authorization: Bearer ***,".repeat(600) + "Authorization: Bearer *** tail";
    let cases = [
        ("raw_strict_header_chain", raw, RuleSet::AUTH_HEADERS_STRICT),
        (
            "redacted_strict_header_chain",
            expected.clone(),
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        ("redacted_all_header_chain", expected.clone(), RuleSet::ALL),
    ];
    let handle = std::thread::Builder::new()
        .stack_size(512 * 1024)
        .spawn(move || {
            for (label, text, rules) in cases {
                let out = scrub(&text, rules);
                assert_eq!(out, expected, "{label}");
                assert_eq!(scrub(&out, rules), out, "{label}: not a fixed point");
            }
        })
        .expect("small-stack worker thread");
    handle
        .join()
        .expect("redacted strict header chains overflowed the stack");
}

#[test]
fn unknown_scheme_mid_element_and_trailing_comma_quoted_lists_fail_closed() {
    let cases = [
        (
            r#"Authorization: CustomScheme k1, x "k2" TOPSECRET"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, x "k2" y TOPSECRET&status=200"#,
            "Authorization: ***&status=200",
        ),
        (
            r#"Authorization: CustomScheme k1, \\"k2\\" TOPSECRET"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, \\\\"k2\\\\" TOPSECRET"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, "k2", SECRET"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1,"k2", SECRET"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, \"k2\", SECRET"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, \"\" TOPSECRET"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, "k2", token=SECRET"#,
            "Authorization: ***",
        ),
        (
            r#"authorization=CustomScheme k1, "k2", SECRET&status=200"#,
            "authorization=***&status=200",
        ),
        (
            r#"Authorization: CustomScheme k1, x "k2" status=200"#,
            "Authorization: *** status=200",
        ),
        (
            r#"Authorization: CustomScheme k1, "value""#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, \"value\""#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, "next": "safe"}"#,
            r#"Authorization: ***, "next": "safe"}"#,
        ),
        (
            r#"Authorization: "KEY_ONE", "KEY_TWO""#,
            "Authorization: ***",
        ),
        (r#"Authorization: k1, "k2""#, "Authorization: ***"),
        (
            r#"Authorization: CustomScheme k1, "k2""#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme "k1", "k2""#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, "a status=SECRET""#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, " status=SECRET"#,
            "Authorization: ***",
        ),
        (
            r#"authorization=CustomScheme k1, "&SECRET""#,
            "authorization=***",
        ),
        (r#"authorization="KEY_ONE", "KEY_TWO""#, "authorization=***"),
    ];
    for (text, expected) in cases {
        for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
            let once = scrub_log_text_once(text, rules);
            assert_eq!(once.as_ref(), expected, "{text:?} ({rules:?})");
            let out = scrub(text, rules);
            assert_eq!(out, expected, "{text:?} ({rules:?})");
            assert_eq!(scrub(&out, rules), out, "fixed point: {text:?}");
        }
    }
    for name in AUTH_HEADER_NAMES {
        for (delimiter, want) in [(": ", format!("{name}: ***")), ("=", format!("{name}=***"))] {
            let text = format!("{name}{delimiter}\"KEY_ONE\", \"KEY_TWO\"");
            let out = scrub(&text, RuleSet::AUTH_HEADERS_STRICT);
            assert_eq!(out, want, "{text:?}");
            assert_eq!(
                scrub(&out, RuleSet::AUTH_HEADERS_STRICT),
                out,
                "fixed point: {text:?}"
            );
        }
    }
}

#[test]
fn line_bracket_tracker_matches_the_direct_scan_for_every_closer() {
    let lines = [
        "(log line [ok] {k: v}) status",
        r#"error="expected [\" Proxy-Authorization: ] mac"#,
        r#"('Authorization: Bearer ) text")"#,
        r#"a\\\"b (x) c"#,
    ];
    for line in lines {
        let mut tracker = LineBracketTracker::default();
        for pos in 0..=line.len() {
            for &closer in b")]}>" {
                let direct_cursor = tracker.snapshot_at(line, pos);
                let direct = tracker.direct_match_closer(line, pos, &direct_cursor, closer);
                let mut persistent_cursor = tracker.snapshot_at(line, pos);
                let persistent = tracker.match_closer(line, pos, &mut persistent_cursor, closer);
                assert_eq!(persistent, direct, "closer mismatch at {pos} in {line:?}");
            }
        }
    }
    let at_capacity = "(".repeat(DIRECT_BRACKET_STACK_CAPACITY - 1);
    let mut store = DirectBracketStore::default();
    assert_eq!(
        scan_bracket_line(&mut store, at_capacity.as_bytes(), at_capacity.len()),
        Some(DIRECT_BRACKET_STACK_CAPACITY as u32 - 1)
    );
    let over_capacity = "(".repeat(DIRECT_BRACKET_STACK_CAPACITY);
    let mut store = DirectBracketStore::default();
    assert_eq!(
        scan_bracket_line(&mut store, over_capacity.as_bytes(), over_capacity.len()),
        None
    );
}

#[test]
fn line_bracket_tracker_cursor_revalidation_replays_popped_hops() {
    let line_b = "[other line]]";
    let line_a = "((Authorization: ))) status";
    let text = format!("{line_b}\n{line_a}");
    let line_start = line_b.len() + 1;
    let frame_start = line_start + 2;
    let mut tracker = LineBracketTracker::default();
    let mut cursor = tracker.snapshot_at(&text, frame_start);
    assert!(tracker.match_closer(&text, frame_start, &mut cursor, b')'));
    let _ = tracker.snapshot_at(&text, 0);
    assert!(tracker.match_closer(&text, frame_start, &mut cursor, b')'));
    assert!(!tracker.match_closer(&text, frame_start, &mut cursor, b')'));

    let mut fresh = LineBracketTracker::default();
    let mut fresh_cursor = fresh.snapshot_at(&text, frame_start);
    assert!(fresh.match_closer(&text, frame_start, &mut fresh_cursor, b')'));
    assert!(fresh.match_closer(&text, frame_start, &mut fresh_cursor, b')'));
    assert!(!fresh.match_closer(&text, frame_start, &mut fresh_cursor, b')'));
}

#[test]
fn legacy_effective_name_start_stops_before_literal_escape_letters() {
    for (text, default_want, encoded_want, strict_want, all_want) in [
        (
            "\\nAuthorization: CustomScheme SECRETALPHA123",
            "\\nAuthorization: CustomScheme ***",
            "\\nAuthorization: CustomScheme ***",
            "\\nAuthorization: ***",
            "\\nAuthorization: ***",
        ),
        (
            "\\rX-Authorization: CustomScheme SECRETALPHA123",
            "\\rX-Authorization: CustomScheme ***",
            "\\rX-Authorization: CustomScheme SECRETALPHA123",
            "\\rX-Authorization: CustomScheme SECRETALPHA123",
            "\\rX-Authorization: CustomScheme ***",
        ),
        (
            "\\tProxy-Authorization: CustomScheme SECRETALPHA123",
            "\\tProxy-Authorization: CustomScheme ***",
            "\\tProxy-Authorization: CustomScheme ***",
            "\\tProxy-Authorization: ***",
            "\\tProxy-Authorization: ***",
        ),
    ] {
        for (rules, want) in [
            (RuleSet::DEFAULT, default_want),
            (RuleSet::AUTH_HEADERS, default_want),
            (RuleSet::AUTH_HEADERS_EXTENDED, encoded_want),
            (RuleSet::AUTH_HEADERS_STRICT, strict_want),
            (RuleSet::ALL, all_want),
        ] {
            let got = scrub(text, rules);
            assert_eq!(got, want, "{rules:?} on {text:?}");
            assert_eq!(scrub(&got, rules), got);
        }
    }
    assert_eq!(legacy_effective_name_start(b"X-Authorization", 2), 0);
    assert_eq!(legacy_effective_name_start(b"\\nAuthorization", 2), 2);
    assert_eq!(legacy_effective_name_start(b"\\\\nAuthorization", 3), 2);
}

#[test]
fn strict_frame_ownership_includes_quotes_and_redacted_frames() {
    let text = "X-Authorization: CustomScheme \"Authorization\": \"SECRETALPHA123\"";
    let mut frames = StrictFrameBuf::new();
    let mut candidates = Vec::new();
    let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
        text,
        &mut frames,
        &mut candidates,
        all_anchors(),
    );
    assert_eq!(edits, vec![(48, 62)]);
    assert_eq!(frames.as_slice(), &[(30, 63)]);
    assert_eq!(candidates.as_slice(), &[(30, 63)]);

    for redacted in [
        "X-Authorization: CustomScheme \"Authorization\": \"***\"",
        "X-Authorization: Basic \"Authorization\": \"***\"",
    ] {
        let mut frames = StrictFrameBuf::new();
        let mut candidates = Vec::new();
        let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
            redacted,
            &mut frames,
            &mut candidates,
            all_anchors(),
        );
        assert!(edits.is_empty());
        let owned_start = redacted.find("\"Authorization\"").expect("nested quote");
        assert_eq!(frames.as_slice(), &[(owned_start, redacted.len())]);
        assert!(candidates.is_empty());
    }
    for fixed in [
        text,
        "X-Authorization: CustomScheme \"Authorization\": \"***\"",
        "\"X-Authorization: CustomScheme \"Authorization\": \"SECRETALPHA123\"\"",
    ] {
        for rules in [
            RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT,
            RuleSet::ALL,
        ] {
            let out = scrub(fixed, rules);
            assert!(!out.contains("SECRETALPHA123"), "{rules:?} on {fixed:?}");
            assert_eq!(scrub(&out, rules), out);
            assert_eq!(scrub_log_text_once(&out, rules).as_ref(), out);
        }
    }
}

#[test]
fn anchor_protection_includes_quote_frames_and_keeps_prefix_walk() {
    assert_eq!(
        anchor_protect_start_known_anchor("\"Authorization: x", 1),
        0
    );
    assert_eq!(
        anchor_protect_start_known_anchor("\\\"Authorization: x", 2),
        0
    );
    assert_eq!(
        anchor_protect_start_known_anchor("X \"Authorization: x", 3),
        2
    );
    let text = "Outer: payload \"X-Authorization\": \"Bearer secret123\" tail";
    let start = text.find("payload").expect("payload present");
    let anchors = PreservedAnchors {
        auth_legacy: true,
        auth_strict: true,
        ..PreservedAnchors::default()
    };
    let mut memo = AnchorScanMemo::default();
    let clamped = anchor_prefix_end(text, start, text.len(), anchors, false, &mut memo)
        .expect("payload prefix clamps");
    assert_eq!(
        clamped,
        text.find("\"X-Authorization\"")
            .expect("anchor quote present")
    );
}

#[test]
fn strict_frame_owned_bounds_skip_a_shared_quote_with_the_next_header() {
    let text = "\"Authorization: ***\"Authorization: ***\"Authorization: ***\" ";
    let mut frames = StrictFrameBuf::new();
    let mut candidates = Vec::new();
    let edits = mask_auth_headers_strict_edits_with_frames_and_candidates(
        text,
        &mut frames,
        &mut candidates,
        all_anchors(),
    );
    assert!(edits.is_empty());
    assert!(!frames.as_slice().is_empty());
    assert!(
        frames
            .as_slice()
            .windows(2)
            .all(|pair| pair[0].1 <= pair[1].0),
        "strict frames overlap: {:?}",
        frames.as_slice()
    );
}

#[test]
fn truncated_escaped_wrapper_header_does_not_panic_or_mask() {
    let text = "\\'Authorization: ";
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
    ] {
        assert_fixed_point(text, rules, text);
    }
}

#[test]
fn non_strict_unknown_scheme_masks_tail_after_empty_wrapper_credential() {
    let text = "\\\\\"Authorization: CustomScheme \"secret\"\"";
    for rules in [
        RuleSet::DEFAULT,
        RuleSet::AUTH_HEADERS,
        RuleSet::AUTH_HEADERS_EXTENDED,
        RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_EXTENDED,
    ] {
        assert_fixed_point(text, rules, "\\\\\"Authorization: CustomScheme ***\"");
    }
    assert_fixed_point(
        text,
        RuleSet::AUTH_HEADERS_STRICT,
        "\\\\\"Authorization: ***\"",
    );
}

#[test]
fn non_strict_unknown_scheme_remains_monotonic_across_reconciled_frames() {
    fn spans_cover(upper: &[(usize, usize)], lower: &[(usize, usize)]) -> bool {
        lower.iter().all(|&(start, end)| {
            upper
                .iter()
                .any(|&(u_start, u_end)| u_start <= start && end <= u_end)
        })
    }
    for text in [
        "\"Authorization: \"CustomScheme SECRETALPHA123\"",
        "\"X-Authorization: \"CustomScheme SECRETALPHA123\"",
        "{\"msg\": \"Authorization: \\\"CustomScheme SECRET123\\\"\"}",
        "{\"msg\": \"X-Authorization: \\\"CustomScheme SECRET123\\\"\"}",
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
