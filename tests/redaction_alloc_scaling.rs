#![cfg(feature = "redaction")]
//! Deterministic allocation-count evidence for the redaction scanners through
//! the public `scrub_log_text` entry point. A test-only `GlobalAlloc` wrapper
//! counts only allocations made on the calling thread while tracking is
//! enabled, so libtest harness and peer-thread allocations never pollute the
//! measurement.

use std::borrow::Cow;

use tors::pii_impl::{PiiRules, scrub_pii_report};
use tors::redactor_impl::{
    Boundary, Charset, CompiledRedactor, Replace, RuleSpec, RuleSpecKind, Validator,
};
use tors::scrub_impl::{RuleSet, scrub_log_text};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::measure_allocations;

#[test]
fn ordinary_single_anchor_no_edit_paths_allocate_nothing() {
    let cases: [(&str, RuleSet); 8] = [
        ("Authorization: Bearer ***", RuleSet::AUTH_HEADERS_STRICT),
        (
            "Authorization: Bearer *** status=200",
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        ("Authorization: Bearer \"\"", RuleSet::AUTH_HEADERS_STRICT),
        ("Authorization: Bearer ''", RuleSet::AUTH_HEADERS_STRICT),
        (
            r#"Authorization: Bearer \"\""#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            r#"Authorization: Bearer \\"\\""#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        ("plain log line status=200", RuleSet::DEFAULT),
        ("plain log line request failed", RuleSet::AUTH_HEADERS),
    ];
    for (text, rules) in cases {
        let (_, _) = measure_allocations(|| scrub_log_text(text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
        assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
        assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
    }
}

#[test]
fn bare_cookie_anchor_no_edit_paths_allocate_nothing() {
    let rules_both = RuleSet::AUTH_HEADERS_STRICT | RuleSet::COOKIE_HEADERS;
    for rules in [RuleSet::ALL, rules_both] {
        for text in [
            "Authorization: Bearer Cookie: ***",
            r#"Authorization: Bearer Cookie: ***\"ok\""#,
            r#"Authorization: Bearer Cookie: ***\nnext=1"#,
        ] {
            let _ = measure_allocations(|| scrub_log_text(text, rules));
            let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
            assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
            assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
            assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
            assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
        }
    }
}

#[test]
fn uri_query_api_key_no_edit_paths_allocate_nothing() {
    let composed = RuleSet::API_KEY_HEADERS | RuleSet::URI_QUERY_CREDS_EXTENDED;
    for rules in [RuleSet::API_KEY_HEADERS, composed, RuleSet::ALL] {
        for text in [
            "?api_key=*** rejected",
            "?api_key=\u{00a0}*** trailing",
            r#"{"url":"https://x?api_key=***"}"#,
        ] {
            let _ = measure_allocations(|| scrub_log_text(text, rules));
            let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
            assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
            assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
            assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
            assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
        }
    }
}

#[test]
fn scheme_correlation_no_edit_paths_allocate_nothing() {
    for rules in [RuleSet::AUTH_HEADERS_STRICT, RuleSet::ALL] {
        for text in [
            "Authorization: Bearer~2cfeea2142b1 :: 401",
            "Authorization: Bearer *** :: 401",
        ] {
            let _ = measure_allocations(|| scrub_log_text(text, rules));
            let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
            assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
            assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
            assert_eq!(
                stats.calls, 0,
                "{text:?} under {rules:?} allocated {} bytes across {} calls on a no-edit path",
                stats.bytes, stats.calls
            );
            assert_eq!(
                stats.bytes, 0,
                "{text:?} under {rules:?} allocated bytes on a no-edit path"
            );
        }
    }
}

#[test]
fn preserved_quoted_list_and_array_no_edit_paths_allocate_nothing() {
    let cases: [(&str, RuleSet); 8] = [
        (r#"x-api-key: "***", "***""#, RuleSet::API_KEY_HEADERS),
        (r#"{"x-api-key": []}"#, RuleSet::API_KEY_HEADERS),
        (r#"{"x-api-key": ["***", ""]}"#, RuleSet::API_KEY_HEADERS),
        (r#"{"x-api-key": ["\t", "\n"]}"#, RuleSet::API_KEY_HEADERS),
        (
            r#"{"cookie": ["analytics", "functional"]}"#,
            RuleSet::COOKIE_HEADERS,
        ),
        (
            r#"{"authorization": ["Bearer ***"]}"#,
            RuleSet::AUTH_HEADERS,
        ),
        (
            r#"{"authorization": ["Bearer ***"]}"#,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ),
        (
            r#"{"authorization": ["Bearer ***"]}"#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
    ];
    for (text, rules) in cases {
        let _ = measure_allocations(|| scrub_log_text(text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
        assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
        assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
        assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
    }
}

#[test]
fn reentry_array_no_edit_paths_allocate_nothing() {
    let cases: [(&str, RuleSet); 9] = [
        (
            r#""{\"cookie\": [\"analytics\", \"functional\"]}""#,
            RuleSet::COOKIE_HEADERS,
        ),
        (
            r#""{\\"cookie\\": [\\"analytics\\", \\"functional\\"]}""#,
            RuleSet::COOKIE_HEADERS,
        ),
        (
            r#"{"authorization": ["analytics", "functional"]}"#,
            RuleSet::AUTH_HEADERS,
        ),
        (
            r#""{\"authorization\": [\"analytics\", \"functional\"]}""#,
            RuleSet::AUTH_HEADERS,
        ),
        (
            r#""{\"authorization\": [\"analytics\", \"functional\"]}""#,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ),
        (
            r#""{\\"authorization\\": [\\"analytics\\", \\"functional\\"]}""#,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ),
        (
            r#""\"{\\\"cookie\\\": [\\\"analytics\\\", \\\"functional\\\"]}\""#,
            RuleSet::COOKIE_HEADERS,
        ),
        (
            r#""\"{\\\"authorization\\\": [\\\"analytics\\\", \\\"functional\\\"]}\""#,
            RuleSet::AUTH_HEADERS,
        ),
        (
            r#""\"{\\\"authorization\\\": [\\\"analytics\\\", \\\"functional\\\"]}\""#,
            RuleSet::AUTH_HEADERS_EXTENDED,
        ),
    ];
    for (text, rules) in cases {
        let _ = measure_allocations(|| scrub_log_text(text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
        assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
        assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
        assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
    }
}

#[test]
fn deep_array_no_edit_paths_allocate_nothing() {
    let cases: [(&str, RuleSet); 2] = [
        (
            r#""\"{\\\"x-api-key\\\": [\\\"***\\\"]}\""#,
            RuleSet::API_KEY_HEADERS,
        ),
        (
            r#""\"{\\\"authorization\\\": [\\\"Bearer ***\\\"]}\""#,
            RuleSet::AUTH_HEADERS_STRICT,
        ),
    ];
    for (text, rules) in cases {
        let _ = measure_allocations(|| scrub_log_text(text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
        assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
        assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
        assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
    }
}

#[test]
fn single_element_array_edit_paths_allocate_a_constant_count() {
    let mut counts = Vec::new();
    for length in [32usize, 64, 128] {
        let secret = "a1".repeat(length / 2);
        let text = format!(r#"{{"x-api-key": ["{secret}"]}}"#);
        let expected = r#"{"x-api-key": ["***"]}"#;
        let _ = measure_allocations(|| scrub_log_text(&text, RuleSet::API_KEY_HEADERS));
        let (out, stats) = measure_allocations(|| scrub_log_text(&text, RuleSet::API_KEY_HEADERS));
        assert_eq!(out.as_ref(), expected);
        counts.push(stats.calls);
    }
    assert!(
        counts.iter().all(|&count| count == counts[0]),
        "single-element array edit allocation count grew with payload length: {counts:?}"
    );
}

#[test]
fn ordinary_single_anchor_edit_paths_allocate_a_constant_count() {
    let mut counts = Vec::new();
    for length in [32usize, 64, 128] {
        let secret = "a1".repeat(length / 2);
        let text = format!("Authorization: Bearer {secret}");
        let expected = "Authorization: Bearer ***";
        let _ = measure_allocations(|| scrub_log_text(&text, RuleSet::AUTH_HEADERS_STRICT));
        let (out, stats) =
            measure_allocations(|| scrub_log_text(&text, RuleSet::AUTH_HEADERS_STRICT));
        assert_eq!(out.as_ref(), expected);
        counts.push(stats.calls);
    }
    assert!(
        counts.iter().all(|&count| count == counts[0]),
        "ordinary single-anchor edit allocation count grew with payload length: {counts:?}"
    );
}

#[test]
fn uri_query_api_key_edit_paths_allocate_a_constant_count() {
    for rules in [RuleSet::API_KEY_HEADERS, RuleSet::ALL] {
        let mut counts = Vec::new();
        for length in [32usize, 64, 128] {
            let secret = "a1".repeat(length / 2);
            let text = format!("?api_key={secret} rejected");
            let expected = "?api_key=*** rejected";
            let _ = measure_allocations(|| scrub_log_text(&text, rules));
            let (out, stats) = measure_allocations(|| scrub_log_text(&text, rules));
            assert_eq!(out.as_ref(), expected);
            counts.push(stats.calls);
        }
        assert!(
            counts.iter().all(|&count| count == counts[0]),
            "URI-query edit allocation count grew with payload length under {rules:?}: {counts:?}"
        );
    }
}

#[test]
fn correlation_status_tail_edit_paths_allocate_a_constant_count() {
    let cases: [(&str, RuleSet); 4] = [
        (
            "Authorization: Bearer {secret} :: 401",
            RuleSet::AUTH_HEADERS,
        ),
        ("Authorization: Bearer {secret} :: 401", RuleSet::ALL),
        (
            "Authorization: Bearer~2cfeea2142b1 :: {secret}",
            RuleSet::AUTH_HEADERS_STRICT,
        ),
        (
            "Authorization: Bearer~2cfeea2142b1 :: {secret}",
            RuleSet::ALL,
        ),
    ];
    for (template, rules) in cases {
        let mut counts = Vec::new();
        for length in [32usize, 64, 128] {
            let secret = "a1".repeat(length / 2);
            let text = template.replace("{secret}", &secret);
            let expected = if template.contains("Bearer~") {
                "Authorization: Bearer~2cfeea2142b1 ***".to_owned()
            } else {
                "Authorization: Bearer *** :: 401".to_owned()
            };
            let _ = measure_allocations(|| scrub_log_text(&text, rules));
            let (out, stats) = measure_allocations(|| scrub_log_text(&text, rules));
            assert_eq!(out.as_ref(), expected);
            counts.push(stats.calls);
        }
        assert!(
            counts.iter().all(|&count| count == counts[0]),
            "correlation tail edit allocation count grew with payload length for {template:?} under {rules:?}: {counts:?}"
        );
    }
}

fn assert_linear_allocation_growth(
    label: &str,
    build: impl Fn(usize) -> String,
    expected: impl Fn(usize) -> String,
    rules: RuleSet,
) {
    assert_linear_allocation_growth_with_sizes(&[500, 1_000, 2_000], label, build, expected, rules);
}

fn assert_linear_allocation_growth_with_sizes(
    sizes: &[usize],
    label: &str,
    build: impl Fn(usize) -> String,
    expected: impl Fn(usize) -> String,
    rules: RuleSet,
) {
    let texts: Vec<String> = sizes.iter().map(|&size| build(size)).collect();
    let _ = measure_allocations(|| scrub_log_text(&texts[0], rules));
    let mut stats_by_size = Vec::with_capacity(sizes.len());
    for (size, text) in sizes.iter().zip(&texts) {
        let expected = expected(*size);
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), expected);
        // Worst-case gross allocation across the fixed-point rounds and active
        // header lanes (up to 2 bracket-indexing lanes x 2 rounds) is ~160N
        // bytes (line-scoped tops 4N + compact nodes <= 8N live / <32N gross
        // per lane-pass, plus output/edit/memo slack); 192N + 64 KiB leaves a
        // margin while still rejecting any O(N^2) tracker rebuild or per-input
        // byte vector.
        assert!(
            stats.bytes <= 192 * text.len() + 64 * 1024,
            "{label} gross allocation {} bytes exceeds 192*len+64KiB for {} input bytes",
            stats.bytes,
            text.len(),
        );
        stats_by_size.push(stats);
    }
    let allocation_counts: Vec<usize> = stats_by_size.iter().map(|stats| stats.calls).collect();
    let byte_counts: Vec<usize> = stats_by_size.iter().map(|stats| stats.bytes).collect();
    for counts in allocation_counts.windows(2) {
        let previous = counts[0];
        let next = counts[1];
        assert!(
            next <= previous.saturating_mul(2).saturating_add(8),
            "{label} allocations grew faster than linearly: {allocation_counts:?}"
        );
    }
    for bytes in byte_counts.windows(2) {
        let previous = bytes[0];
        let next = bytes[1];
        assert!(
            next <= previous.saturating_mul(3).saturating_add(16 * 1024),
            "{label} gross allocated bytes grew faster than linearly: {byte_counts:?}"
        );
    }
    assert!(
        byte_counts[2] <= byte_counts[0].saturating_mul(6).saturating_add(64 * 1024),
        "{label} 4x input span grew gross bytes faster than 6x: {byte_counts:?}"
    );
}

#[test]
fn flood_shapes_keep_bounded_linear_allocation_growth() {
    assert_linear_allocation_growth(
        "adjacent empty bearer frames",
        |count| {
            "Authorization: Bearer secret123456 ".to_owned()
                + &"'Authorization: Bearer ".repeat(count)
        },
        |count| "Authorization: Bearer *** ".to_owned() + &"'Authorization: Bearer ".repeat(count),
        RuleSet::AUTH_HEADERS,
    );
    assert_linear_allocation_growth(
        "strict clean structural tail",
        |count| "Authorization: Bearer abcdef123456".to_owned() + &"&:".repeat(count),
        |_| "Authorization: Bearer ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "legacy clean structural tail",
        |count| "Authorization: Bearer abcdef123456".to_owned() + &"&:".repeat(count),
        |_| "Authorization: Bearer ***".to_owned(),
        RuleSet::AUTH_HEADERS,
    );
    assert_linear_allocation_growth(
        "clean-tail separator flood",
        |count| "Authorization: Bearer abc".to_owned() + &"&;".repeat(count),
        |_| "Authorization: Bearer ***;".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "following Authorization header boundaries",
        |count| "Authorization: Bearer abc,".repeat(count) + "Authorization: Bearer \"abc\" tail",
        |count| "Authorization: Bearer ***,".repeat(count) + "Authorization: Bearer *** tail",
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "single-hop interval subsumption",
        |count| "x-api-key: ".to_owned() + &"access_token=a|".repeat(count) + " secret",
        |_| "x-api-key: ***".to_owned(),
        RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
    );
    assert_linear_allocation_growth(
        "nested delimiter subsumption",
        |count| "x-api-key:access_token=".repeat(count) + "tok",
        |_| "x-api-key:access_token=***".to_owned(),
        RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
    );
    assert_linear_allocation_growth(
        "multi-hop anchor chains",
        |count| "x-api-key: ".to_owned() + &"access_token=t;".repeat(count) + " secret",
        |_| "x-api-key: ***".to_owned(),
        RuleSet::API_KEY_HEADERS | RuleSet::OAUTH_TOKENS,
    );
    assert_linear_allocation_growth(
        "deep matched container nesting",
        |count| "(".repeat(count) + "Authorization: " + &")".repeat(count) + " status=200",
        |count| "(".repeat(count) + "Authorization: " + &")".repeat(count) + " status=200",
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "prefix closer mismatch flood",
        |count| "(".repeat(count) + &"]".repeat(count) + " Authorization: ) mac=TOPSECRET123",
        |count| "(".repeat(count) + &"]".repeat(count) + " Authorization: ***",
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "list-wrapped empty frame chain",
        |count| {
            "[".to_owned()
                + &"(Authorization: Bearer ), ".repeat(count)
                + "(x-api-key: )] status=200"
        },
        |count| {
            "[".to_owned()
                + &"(Authorization: Bearer ), ".repeat(count)
                + "(x-api-key: )] status=200"
        },
        RuleSet::ALL,
    );
    assert_linear_allocation_growth(
        "excess closer list-wrapped chain",
        |count| {
            "[".to_owned()
                + &"(Authorization: Bearer )), ".repeat(count)
                + "(x-api-key: )] status=200"
        },
        |count| "[".to_owned() + &"(Authorization: Bearer )), ".repeat(count) + "(x-api-key: ***",
        RuleSet::ALL,
    );
    assert_linear_allocation_growth(
        "out-of-order multi-anchor boundaries",
        |count| {
            "Authorization: Bearer tok (Authorization: ) (Authorization: ) trailing status=200 "
                .repeat(count)
        },
        |_| {
            "Authorization: Bearer *** (Authorization: ***(Authorization: *** status=200 "
                .to_owned()
        },
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "leading ampersand run",
        |count| "Authorization: ".to_owned() + &"&".repeat(count) + "mac=TOPSECRET123",
        |_| "Authorization: ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "known-scheme comma run",
        |count| "Authorization: Bearer ".to_owned() + &", ".repeat(count) + "TOPSECRET123",
        |_| "Authorization: Bearer ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "quote barrier prefix",
        |count| "error=\"expected [\" ".repeat(count) + "Proxy-Authorization: ] mac=TOPSECRET123",
        |count| "error=\"expected [\" ".repeat(count) + "Proxy-Authorization: ***",
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "nested oauth auth legacy extended strict chain",
        |count| "Authorization: Bearer ".to_owned() + &"x-api-key: ".repeat(count) + "secret123456",
        |_| "Authorization: Bearer ***".to_owned(),
        RuleSet::OAUTH_TOKENS
            | RuleSet::AUTH_HEADERS
            | RuleSet::AUTH_HEADERS_EXTENDED
            | RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "mixed-delimiter status suffix reuse",
        |count| "\"Authorization: x \"\":: 401 \" \"authorization=x \"\":: 401 \" ".repeat(count),
        |count| {
            "\"Authorization: ***\"".to_owned()
                + &"authorization=***\"Authorization: ***\"".repeat(count - 1)
                + "authorization=***\" "
        },
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "mixed-delimiter bearer-empty suffix reuse",
        |count| "\"Authorization: Bearer \"\" \" \"authorization=Bearer \"\" \" ".repeat(count),
        |_| "\"Authorization: Bearer ***\" \" ".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "four-key mixed-delimiter quote-wrapper suffix reuse",
        |count| {
            "\"Authorization: x \"\" y\" \"authorization=x \"\" y\" \
             'Authorization: x '' y' 'authorization=x '' y' "
                .repeat(count)
        },
        |count| {
            "\"Authorization: ***\" \"authorization=***\" \
             'Authorization: ***' 'authorization=***' "
                .repeat(count)
        },
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "strict empty-quote ampersand tail flood",
        |count| "Authorization: ".to_owned() + &"\"\"&".repeat(count) + "Z",
        |_| "Authorization: ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "strict empty-quote semicolon tail flood",
        |count| "Authorization: tok".to_owned() + &"; \"\"".repeat(count) + "Z",
        |_| "Authorization: ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "quoted header list flood",
        |count| "x-api-key: ".to_owned() + &"\"a\", ".repeat(count) + "\"secret\"",
        |_| "x-api-key: ***".to_owned(),
        RuleSet::API_KEY_HEADERS,
    );
    assert_linear_allocation_growth(
        "quoted cookie list flood",
        |count| "Cookie: theme=\"dark\", ".to_owned() + &"a=v, ".repeat(count) + "session=secret",
        |_| "Cookie: ***".to_owned(),
        RuleSet::COOKIE_HEADERS,
    );
    assert_linear_allocation_growth(
        "flat serialized header array flood",
        |count| "{\"x-api-key\": [".to_owned() + &"\"a\", ".repeat(count) + "\"a\"]}",
        |count| "{\"x-api-key\": [".to_owned() + &"\"***\", ".repeat(count) + "\"***\"]}",
        RuleSet::API_KEY_HEADERS,
    );
    assert_linear_allocation_growth(
        "nested serialized header array reentry flood",
        |count| "{\"authorization\": [\"a\", \"authorization\": [\"a\", ".repeat(count),
        |count| {
            "{\"authorization\": [\"a\", \"authorization\": [\"a\", ".to_owned()
                + &"{\"authorization\": [\"***\", \"***\"*** ***, ".repeat(count - 1)
        },
        RuleSet::AUTH_HEADERS,
    );
    assert_linear_allocation_growth(
        "nested cookie watermark flood",
        |count| {
            "{\"cookie\": [\"a\", {\"cookie\": [\"a\", ".repeat(count)
                + "\"\""
                + &"]}".repeat(count)
        },
        |_| "{\"cookie\": [\"a\", {\"cookie\": ***".to_owned(),
        RuleSet::COOKIE_HEADERS,
    );
    assert_linear_allocation_growth(
        "deeply nested serialized header array flood",
        |count| {
            "{\"x-api-key\": ".to_owned() + &"[".repeat(count) + "\"k\"" + &"]".repeat(count) + "}"
        },
        |count| {
            "{\"x-api-key\": ".to_owned()
                + &"[".repeat(count)
                + "\"***\""
                + &"]".repeat(count)
                + "}"
        },
        RuleSet::API_KEY_HEADERS,
    );
    assert_linear_allocation_growth(
        "nested query-anchor ampersand flood",
        |count| "x-api-key: ".to_owned() + &"&api_key=a".repeat(count) + " secret",
        |_| "x-api-key: ***".to_owned(),
        RuleSet::ALL,
    );
    assert_linear_allocation_growth(
        "nested query-anchor space flood",
        |count| "x-api-key: ".to_owned() + &"?api_key=a ".repeat(count) + "secret",
        |_| "x-api-key: ***".to_owned(),
        RuleSet::ALL,
    );
    assert_linear_allocation_growth(
        "repeated correlation status diagnostics",
        |count| "Authorization: Bearer~2cfeea2142b1".to_owned() + &" :: 401".repeat(count),
        |count| "Authorization: Bearer~2cfeea2142b1".to_owned() + &" :: 401".repeat(count),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "repeated malformed correlation status tails",
        |count| "Authorization: Bearer~2cfeea2142b1".to_owned() + &" :: SECRET".repeat(count),
        |_| "Authorization: Bearer~2cfeea2142b1 ***".to_owned(),
        RuleSet::AUTH_HEADERS_STRICT,
    );
    assert_linear_allocation_growth(
        "repeated correlation status headers",
        |count| "Authorization: Bearer~2cfeea2142b1 :: 401 ".repeat(count),
        |count| "Authorization: Bearer~2cfeea2142b1 :: 401 ".repeat(count),
        RuleSet::AUTH_HEADERS_STRICT,
    );
}

#[test]
fn strict_frame_buffer_stays_inline_through_eight_frames_then_spills_linearly() {
    let rules = RuleSet::AUTH_HEADERS | RuleSet::AUTH_HEADERS_STRICT;
    for count in 1..=8 {
        let text = "Authorization: Bearer ***\n".repeat(count);
        let _ = measure_allocations(|| scrub_log_text(&text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(&text, rules));
        assert!(matches!(out, Cow::Borrowed(_)));
        assert_eq!(out.as_ref(), text);
        assert_eq!(
            stats.calls, 0,
            "{count} inline strict frames allocated {} bytes across {} calls",
            stats.bytes, stats.calls
        );
    }
    let small = "Authorization: Bearer ***\n".repeat(9);
    let large = "Authorization: Bearer ***\n".repeat(36);
    let (small_out, small_stats) = measure_allocations(|| scrub_log_text(&small, rules));
    let (large_out, large_stats) = measure_allocations(|| scrub_log_text(&large, rules));
    assert!(matches!(small_out, Cow::Borrowed(_)));
    assert!(matches!(large_out, Cow::Borrowed(_)));
    assert_eq!(small_out.as_ref(), small);
    assert_eq!(large_out.as_ref(), large);
    assert!(small_stats.calls > 0, "9 strict frames should spill once");
    assert!(
        large_stats.bytes <= 192 * large.len() + 64 * 1024,
        "strict frame spill grew superlinearly: {} bytes for {} input bytes",
        large_stats.bytes,
        large.len()
    );
}

#[test]
fn unbracketed_clean_conninfo_no_edit_paths_allocate_nothing() {
    let rules = RuleSet::URI_QUERY_CREDS_EXTENDED | RuleSet::LIBPQ_CONNINFO_CREDS;
    for text in [
        "host=db user=app",
        "host=db password_extra=app",
        "?host=db&user=app",
    ] {
        let _ = measure_allocations(|| scrub_log_text(text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
        assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
        assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
        assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
    }
}

#[test]
fn conninfo_quote_comma_and_nested_container_floods_allocate_linearly() {
    let rules = RuleSet::URI_QUERY_CREDS_EXTENDED;
    assert_linear_allocation_growth(
        "unescaped conninfo quote/comma flood",
        |count| {
            let mut text = String::from("{\"u\":\"?password=x");
            text.push_str(&"\",\"a\":\"b".repeat(count));
            text.push('"');
            text
        },
        |_| "{\"u\":\"?password=***".to_owned(),
        rules,
    );
    assert_linear_allocation_growth(
        "escaped conninfo quote/comma flood",
        |count| {
            let mut text = String::from("{\"u\":\"?password=x");
            text.push_str(&r#"\",\"a\":\"b"#.repeat(count));
            text.push_str(r#"\""#);
            text
        },
        |_| "{\"u\":\"?password=***".to_owned(),
        rules,
    );
    assert_linear_allocation_growth(
        "single-opener multi-parameter conninfo flood",
        |count| {
            let mut text = String::from("{\"u\":\"?password=x\"");
            text.push_str(&",\"a\":\"?password=y\"".repeat(count));
            text.push('}');
            text
        },
        |count| {
            let mut text = String::from("{\"u\":\"?password=***\"");
            text.push_str(&",\"a\":\"?password=***\"".repeat(count));
            text.push('}');
            text
        },
        rules,
    );
    assert_linear_allocation_growth_with_sizes(
        &[500, 750, 1_000],
        "distinct serialized conninfo arities",
        |count| {
            let mut text = String::from("{\"u\":\"?password=x");
            for arity in (1..=count).step_by(2) {
                text.push_str(&"\\".repeat(arity));
                text.push_str("\",");
            }
            text
        },
        |_| "{\"u\":\"?password=***".to_owned(),
        rules,
    );
    assert_linear_allocation_growth(
        "nested multi-opener conninfo container flood",
        |count| {
            let mut text = "{\"a\":".repeat(count);
            text.push_str("\"https://x?password=secret\"");
            text.push_str(&"}".repeat(count));
            text
        },
        |count| {
            let mut text = "{\"a\":".repeat(count);
            text.push_str("\"https://x?password=***\"");
            text.push_str(&"}".repeat(count));
            text
        },
        rules,
    );
}

#[test]
fn unknown_scheme_no_edit_paths_allocate_nothing_and_bulk_grows_linearly() {
    for (text, rules) in [
        ("Authorization: CustomScheme secretword", RuleSet::DEFAULT),
        ("Authorization: SSWS ***", RuleSet::DEFAULT),
        ("Authorization: SSWS ***", RuleSet::AUTH_HEADERS_EXTENDED),
        ("?authorization=unable to&next=1", RuleSet::DEFAULT),
        (
            r#"{"Authorization": "Unsupported token expired 401"}"#,
            RuleSet::DEFAULT,
        ),
    ] {
        let _ = measure_allocations(|| scrub_log_text(text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "no-edit path changed {text:?}");
        assert!(matches!(out, Cow::Borrowed(_)), "{text:?} was copied");
        assert_eq!(stats.calls, 0, "{text:?} allocated on a no-edit path");
        assert_eq!(stats.bytes, 0, "{text:?} allocated bytes on a no-edit path");
    }
    assert_linear_allocation_growth(
        "repeated unknown-scheme auth headers",
        |count| "Authorization: SSWS tok123\n".repeat(count),
        |count| "Authorization: SSWS ***\n".repeat(count),
        RuleSet::DEFAULT,
    );
    assert_linear_allocation_growth(
        "repeated ambiguous unknown-scheme auth headers",
        |count| "Authorization: AbcdefGhijKlmnop token=secret\n".repeat(count),
        |count| "Authorization: ***\n".repeat(count),
        RuleSet::DEFAULT,
    );
    assert_linear_allocation_growth(
        "repeated ambiguous unknown-scheme extended headers",
        |count| "Authorization: CustomSchemeSignature token=secret status=200\n".repeat(count),
        |count| "Authorization: *** status=200\n".repeat(count),
        RuleSet::AUTH_HEADERS_EXTENDED,
    );
}

#[cfg(feature = "fold")]
#[test]
fn folded_ambiguous_unknown_scheme_headers_allocate_linearly() {
    use tors::fold_impl;
    use tors::redactor_impl::{BuiltinRule, CompiledRedactor, RuleSpec, RuleSpecKind};

    let redactor = CompiledRedactor::compile(
        vec![RuleSpec {
            name: "auth".to_owned(),
            label: None,
            priority: 0,
            stage: 0,
            validator: None,
            allow_prefixes: Vec::new(),
            allow_exact: Vec::new(),
            allow_case_insensitive: false,
            replace: None,
            kind: RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:default").expect("a known preset"),
            },
        }],
        None,
        None,
    )
    .expect("the builtin compiles");
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
    let sizes = [500, 1_000, 2_000];
    let mut stats_by_size = Vec::with_capacity(sizes.len());
    for count in sizes {
        let mut text = "Authorization: AbcdefGhijKlmnop token=secret\n".repeat(count);
        text.pop();
        let mut expected = "Authorization: ***\n".repeat(count);
        expected.pop();
        let (out, stats) = measure_allocations(|| {
            redactor
                .scrub_folded(&text, mode, false, None)
                .expect("the folded scan runs")
        });
        assert_eq!(out.as_ref(), expected, "folded ambiguous output changed");
        assert!(
            stats.bytes <= 192 * text.len() + 64 * 1024,
            "folded ambiguous gross allocation {} bytes exceeds bound for {} input bytes",
            stats.bytes,
            text.len(),
        );
        stats_by_size.push(stats);
    }
    for counts in stats_by_size
        .windows(2)
        .map(|pair| (pair[0].calls, pair[1].calls))
    {
        assert!(
            counts.1 <= counts.0.saturating_mul(2).saturating_add(8),
            "folded ambiguous allocations grew faster than linearly: {stats_by_size:?}"
        );
    }
    assert!(
        stats_by_size[2].bytes
            <= stats_by_size[0]
                .bytes
                .saturating_mul(6)
                .saturating_add(64 * 1024),
        "folded ambiguous gross bytes grew faster than linearly: {stats_by_size:?}"
    );
}

#[test]
fn scrub_pii_report_eliminates_per_match_token_clones() {
    let count = 256usize;
    let unit = "AKIAABCDEFGHIJKLMNOP a@b.co 415-555-2671 4111111111111111 ";
    let expected_unit = "AKIA~457643f44d19 @b.co~80305c9bb1bb ~48c1cea5f658 cc~9bbef1947662 ";
    let text = unit.repeat(count);
    let expected = expected_unit.repeat(count);
    let _ = measure_allocations(|| scrub_pii_report(&text, PiiRules::ALL, ""));
    let (report, stats) = measure_allocations(|| scrub_pii_report(&text, PiiRules::ALL, ""));
    assert_eq!(report.text, expected);
    assert_eq!(report.email_count, count);
    assert_eq!(report.phone_count, count);
    assert_eq!(report.key_counts.iter().sum::<usize>(), count);
    assert_eq!(report.structured_counts.iter().sum::<usize>(), count);
    assert!(report.skipped_counts.iter().all(|&count| count == 0));
    assert_eq!(report.spans.len(), 4 * count);
    assert!(
        stats.calls < 4 * count,
        "scrub_pii_report allocated {} calls for {} matches",
        stats.calls,
        4 * count
    );
}

#[test]
fn multiline_leading_closers_reuse_line_index_buffers() {
    let text = "(Authorization: ) status=200\n".repeat(20_000);

    let (out, stats) = measure_allocations(|| scrub_log_text(&text, RuleSet::AUTH_HEADERS_STRICT));

    assert!(matches!(out, Cow::Borrowed(_)));
    assert_eq!(out.as_ref(), text);
    assert!(
        stats.bytes <= 64 * 1024,
        "line-index buffers were not reused across records: {} bytes across {} calls",
        stats.bytes,
        stats.calls,
    );
}

#[test]
fn multiline_single_leading_closer_allocates_bounded_to_line_not_whole_input() {
    let prefix = "(log line [ok] {k: v})\n".repeat(45_000);
    let tail = "(Authorization: ) status=200\n";
    let text = format!("{prefix}{tail}");
    assert!(text.len() > 1_000_000, "test fixture should exceed 1 MiB");

    let (out, stats) = measure_allocations(|| scrub_log_text(&text, RuleSet::AUTH_HEADERS_STRICT));
    assert!(
        matches!(out, Cow::Borrowed(_)),
        "clean matched-container line should remain borrowed"
    );
    assert_eq!(out.as_ref(), text);
    // Indexing only the queried line bounds heap allocation to O(line_len)
    // rather than scaling with the full ~1 MiB multi-line input.
    assert!(
        stats.bytes <= 16 * 1024,
        "expected line-scoped bracket index (<= 16 KiB) on ~1 MiB multi-line input, got {} bytes across {} calls",
        stats.bytes,
        stats.calls,
    );
}

#[test]
fn single_line_leading_closer_near_start_allocates_bounded_to_prefix_not_trailing_prose() {
    let trailing_prose = "a".repeat(1_048_576);

    // Matched no-edit header near offset 0 with 1 MiB of trailing prose on the
    // same line must index only through the queried prefix offset, never the
    // trailing megabyte.
    let no_edit_text = format!("(Authorization: ) status=200 {trailing_prose}");
    let (out, stats) =
        measure_allocations(|| scrub_log_text(&no_edit_text, RuleSet::AUTH_HEADERS_STRICT));
    assert!(
        matches!(out, Cow::Borrowed(_)),
        "clean matched-container single-line input should remain borrowed"
    );
    assert_eq!(out.as_ref(), no_edit_text);
    assert!(
        stats.bytes <= 16 * 1024,
        "expected prefix-bounded bracket index (<= 16 KiB) on ~1 MiB trailing prose, got {} bytes across {} calls",
        stats.bytes,
        stats.calls,
    );

    // Unmatched header near offset 0 emitting an 18-byte masked value must not
    // add a 4x eager whole-line bracket index on top of the output buffer.
    let edit_text = format!("Authorization: ) {trailing_prose}");
    let (out, stats) =
        measure_allocations(|| scrub_log_text(&edit_text, RuleSet::AUTH_HEADERS_STRICT));
    assert_eq!(out.as_ref(), "Authorization: ***");
    assert!(
        stats.bytes <= edit_text.len() + 64 * 1024,
        "expected prefix-bounded bracket index on edit path (<= input + 64 KiB), got {} bytes across {} calls for {} input bytes",
        stats.bytes,
        stats.calls,
        edit_text.len(),
    );
}

fn dense_prefix_redactor(replace: Replace) -> CompiledRedactor {
    CompiledRedactor::compile(
        vec![RuleSpec {
            name: "tok".to_owned(),
            label: None,
            priority: 0,
            stage: 0,
            validator: None,
            allow_prefixes: Vec::new(),
            allow_exact: Vec::new(),
            allow_case_insensitive: false,
            replace: Some(replace),
            kind: RuleSpecKind::Prefix {
                prefixes: vec!["secret".to_owned()],
                min_tail: 10,
                max_tail: Some(10),
                maximal: true,
                tail_charset: Charset::Digits,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        }],
        None,
        None,
    )
    .expect("the dense prefix rule compiles")
}

#[test]
fn dense_rendered_spans_allocate_no_more_than_the_drop_reference() {
    let unit = "secret1234567890 ";
    let drop = dense_prefix_redactor(Replace::Drop);
    let modes = [
        (Replace::Literal("***".to_owned()), "***"),
        (Replace::Template("[{rule}]".to_owned()), "[tok]"),
        (Replace::Token(Some("tok".to_owned())), "tok~a53aa2d1d971"),
    ];
    for count in [32usize, 128, 512] {
        let text = unit.repeat(count);
        let expected_drop = " ".repeat(count);
        let _ = measure_allocations(|| drop.scrub(&text).expect("the drop scrub succeeds"));
        let (drop_out, drop_stats) =
            measure_allocations(|| drop.scrub(&text).expect("the drop scrub succeeds"));
        assert_eq!(
            drop_out.as_ref(),
            expected_drop,
            "drop output at {count} matches"
        );
        for (replace, replacement) in &modes {
            let redactor = dense_prefix_redactor(replace.clone());
            let expected = format!("{replacement} ").repeat(count);
            let _ = measure_allocations(|| redactor.scrub(&text).expect("scrub succeeds"));
            let (out, stats) =
                measure_allocations(|| redactor.scrub(&text).expect("scrub succeeds"));
            assert_eq!(
                out.as_ref(),
                expected.as_str(),
                "rendered output for {replace:?} at {count} matches"
            );
            assert_eq!(
                stats.calls, drop_stats.calls,
                "{replace:?} allocated {} calls vs {} for Drop at {count} matches",
                stats.calls, drop_stats.calls
            );
            assert_eq!(
                stats.bytes, drop_stats.bytes,
                "{replace:?} allocated {} bytes vs {} for Drop at {count} matches",
                stats.bytes, drop_stats.bytes
            );
            // Candidate/resolved vector growth is logarithmic in `count`; 64
            // leaves generous headroom above that fixed overhead while any
            // per-span intermediate String allocation adds at least `count`.
            assert!(
                stats.calls <= 64,
                "{replace:?} allocated {} calls at {count} matches",
                stats.calls
            );
        }
    }
}

#[test]
fn npi_and_calendar_validators_allocate_nothing_per_candidate() {
    let npi_candidates = [
        "1234567893",
        "1234567890",
        "123456789a",
        "123456789",
        "12345678930",
        "123-45-6789",
        "12345678\u{e9}9",
    ];
    let date_candidates = [
        "02/29/2024",
        "02/29/2023",
        "13/01/2024",
        "31-12-2024",
        " 12/31/2024 ",
        "12/31/2024\u{e9}",
        "12/31",
        "1/2/3/4",
        "\u{a0}2/29/2024",
    ];
    for (validator, candidates) in [
        (Validator::UsNpiLuhn, &npi_candidates[..]),
        (Validator::CalendarDate, &date_candidates[..]),
    ] {
        let expected = candidates
            .iter()
            .filter(|candidate| validator.validate(candidate))
            .count();
        let (accepted, stats) = measure_allocations(|| {
            candidates
                .iter()
                .filter(|candidate| validator.validate(candidate))
                .count()
        });
        assert_eq!(accepted, expected, "validator verdict count");
        assert!(
            accepted > 0 && accepted < candidates.len(),
            "fixture must cover both accept and reject for {validator:?}"
        );
        assert_eq!(
            stats.calls, 0,
            "{validator:?} performed {} allocations on plausible-length candidates",
            stats.calls
        );
        assert_eq!(
            stats.bytes, 0,
            "{validator:?} allocated {} bytes on plausible-length candidates",
            stats.bytes
        );
    }
}

#[test]
fn proven_one_round_selection_allocates_a_single_scan() {
    let rules = RuleSet::URI_USERINFO_PASSWORDLESS;
    let text = "https://token@host\n".repeat(200);
    let expected = "https://***@host\n".repeat(200);
    let _ = measure_allocations(|| scrub_log_text(&expected, rules));
    let (fixed, fixed_stats) = measure_allocations(|| scrub_log_text(&expected, rules));
    assert_eq!(fixed.as_ref(), expected);
    let _ = measure_allocations(|| scrub_log_text(&text, rules));
    let (out, stats) = measure_allocations(|| scrub_log_text(&text, rules));
    assert_eq!(out.as_ref(), expected);
    assert!(matches!(out, Cow::Owned(_)), "firing call must stay owned");
    assert!(
        stats.bytes <= fixed_stats.bytes + text.len() + 1024,
        "single-scan fast path allocated {} bytes; one fixed-point scan plus the output is {} bytes",
        stats.bytes,
        fixed_stats.bytes + text.len() + 1024
    );
    assert!(
        stats.calls <= fixed_stats.calls + 4,
        "single-scan fast path allocated {} calls vs {} for one fixed-point scan",
        stats.calls,
        fixed_stats.calls
    );
}

#[test]
fn composed_firing_scrub_reuses_unchanged_trailing_lane_work() {
    let conn_line = "{\"url\":\"https://x?password=***\"}\n";
    let conns = conn_line.repeat(500);
    let firing_text = format!("a\nDETAIL: v\n{conns}");
    let control_text = format!("a\nplain\n{conns}");
    let expected_firing = format!("a\n\n{conns}");
    let _ = measure_allocations(|| scrub_log_text(&control_text, RuleSet::DEFAULT));
    let (control_out, control_stats) =
        measure_allocations(|| scrub_log_text(&control_text, RuleSet::DEFAULT));
    assert_eq!(control_out.as_ref(), control_text);
    let _ = measure_allocations(|| scrub_log_text(&firing_text, RuleSet::DEFAULT));
    let (out, stats) = measure_allocations(|| scrub_log_text(&firing_text, RuleSet::DEFAULT));
    assert_eq!(out.as_ref(), expected_firing);
    assert!(matches!(out, Cow::Owned(_)), "firing call must stay owned");
    // The trailing conninfo lane already scanned the final text during the
    // firing round; rescanning it on the confirmation round rebuilds its
    // line-scoped bracket index a second time (~one control scan's worth).
    // Unchanged-lane reuse pays only the DETAIL deletion's output buffer.
    let bound = control_stats.bytes + firing_text.len() + 16 * 1024;
    assert!(
        stats.bytes <= bound,
        "firing composed scrub allocated {} bytes, exceeding single-scan bound {} (control {} + output + 16 KiB); trailing unchanged lanes were rescanned",
        stats.bytes,
        bound,
        control_stats.bytes
    );
}

#[test]
fn multi_lane_compiled_builtin_allowlist_allocations_stay_bounded() {
    use tors::redactor_impl::{BuiltinRule, CompiledRedactor, RuleSpec, RuleSpecKind};
    fn redactor(allow_exact: Vec<String>) -> CompiledRedactor {
        CompiledRedactor::compile(
            vec![RuleSpec {
                name: "log".to_owned(),
                label: None,
                priority: 0,
                stage: 0,
                validator: None,
                allow_prefixes: Vec::new(),
                allow_exact,
                allow_case_insensitive: false,
                replace: None,
                kind: RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse("log:all").expect("log:all parses"),
                },
            }],
            None,
            None,
        )
        .expect("the builtin compiles")
    }
    let mixed_unit = "Authorization: Bearer abcdef123456\naccess_token=secret\n?password=leak\nCookie: sid=abc\nAKIAABCDEFGHIJKLMNOP\n";
    let mixed_expected =
        "Authorization: Bearer ***\naccess_token=***\n?password=***\nCookie: ***\n***\n";
    let mixed_preserved =
        "Authorization: Bearer abcdef123456\naccess_token=***\n?password=***\nCookie: ***\n***\n";
    let auth_unit = "Authorization: Bearer abcdef123456\n";
    let auth_expected = "Authorization: Bearer ***\n";
    for (fixture, unit, expected, preserved, byte_slope, fixed_headroom) in [
        (
            "mixed lanes",
            mixed_unit,
            mixed_expected,
            mixed_preserved,
            30usize,
            32 * 1024,
        ),
        // The dense provenance case separates borrowed lanes from the old
        // strict/companion/anchor/owner clones by several KiB at 256 units.
        (
            "dense auth provenance",
            auth_unit,
            auth_expected,
            auth_unit,
            18,
            4 * 1024,
        ),
    ] {
        for (label, redactor, expected_unit) in [
            ("no allowlist", redactor(Vec::new()), expected),
            (
                "exact allowlist",
                redactor(vec!["abcdef123456".to_owned()]),
                preserved,
            ),
        ] {
            let mut stats_by_size = Vec::new();
            for count in [16usize, 64, 256] {
                let text = unit.repeat(count);
                let expected = expected_unit.repeat(count);
                let _ = measure_allocations(|| redactor.scrub(&text));
                let (out, stats) = measure_allocations(|| redactor.scrub(&text));
                let out = out.expect("the scrub succeeds");
                assert_eq!(
                    out.as_ref(),
                    expected.as_str(),
                    "{fixture}/{label} at {count}"
                );
                // Span lanes are merged by borrow: source lane vectors are never
                // cloned into provenance buffers, so allocation stays bounded by
                // the scan output plus small fixed bookkeeping, not extra lane
                // copies proportional to span count.
                assert!(
                    stats.bytes <= byte_slope * text.len() + fixed_headroom,
                    "{fixture}/{label} allocated {} bytes at {count}, exceeding the no-lane-copy bound",
                    stats.bytes
                );
                assert!(
                    stats.calls <= 192,
                    "{fixture}/{label} allocated {} calls at {count}",
                    stats.calls
                );
                stats_by_size.push(stats);
            }
            for (previous, next) in stats_by_size
                .windows(2)
                .map(|pair| (pair[0].bytes, pair[1].bytes))
            {
                assert!(
                    next <= previous.saturating_mul(6).saturating_add(32 * 1024),
                    "{fixture}/{label} gross bytes grew faster than linearly: {stats_by_size:?}"
                );
            }
        }
    }
}
