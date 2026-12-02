//! Behavioural tests for the built-in scrub/fold surface over the public
//! `tors_wasm::core` API: the same code the WASM shell delegates to, driven
//! without a WASM runtime.
//!
//! Assertions read the wire documents the TypeScript layer consumes, so a
//! refactor of the internals keeps them honest, and span assertions slice the
//! input the way `String.prototype.slice` does — by UTF-16 code unit.

use serde_json::Value;
use tors_wasm::core;
use tors_wasm::error::CoreError;

/// `text.slice(start, end)` in JavaScript's UTF-16 code units.
fn js_slice(text: &str, start: usize, end: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    String::from_utf16(&units[start..end]).expect("test spans sit on UTF-16 boundaries")
}

/// The `code` field of a refused call's JSON payload.
fn error_code<T>(result: Result<T, CoreError>) -> String {
    let error = result.err().expect("the call must be refused");
    let payload: Value = serde_json::from_str(&error.to_json()).expect("the payload is JSON");
    payload["code"]
        .as_str()
        .expect("the payload carries a string code")
        .to_owned()
}

fn json(text: &str) -> Value {
    serde_json::from_str(text).expect("the answer is JSON")
}

fn span(report: &Value, index: usize) -> (usize, usize) {
    let span = &report["spans"][index];
    (
        span["start"].as_u64().expect("start is an integer") as usize,
        span["end"].as_u64().expect("end is an integer") as usize,
    )
}

// --- scrub_secrets ------------------------------------------------------

#[test]
fn secret_report_spans_slice_the_input_by_utf16_code_unit() {
    let text = "🔐 日本語 AKIAIOSFODNN7EXAMPLE";
    let report = json(
        &core::scrub_secrets_report_json(text, Some(r#"["aws_access_key"]"#), None)
            .expect("a valid rule selection"),
    );
    let (start, end) = span(&report, 0);
    assert_eq!(report["spans"][0]["type"], "aws_access_key");
    assert_eq!(js_slice(text, start, end), "AKIAIOSFODNN7EXAMPLE");
    assert_eq!(
        report["redacted"]["aws_access_key"], 1,
        "the count array is reported by kind name"
    );
    assert_eq!(
        report["text"],
        core::scrub_secrets(text, Some(r#"["aws_access_key"]"#), None).expect("the same scrub")
    );
}

#[test]
fn secret_presets_and_selection_are_the_documented_sets() {
    // The truncated-PEM lane is opt-in: the default leaves an unterminated
    // block alone, "all" scrubs it through end of text.
    let truncated = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA";
    assert_eq!(
        core::scrub_secrets(truncated, None, None).expect("the default set"),
        truncated
    );
    let all = core::scrub_secrets(truncated, Some("all"), None).expect("the all preset");
    let token = all
        .strip_prefix("PEM~")
        .expect("the PEM block's constant head");
    assert_eq!(token.len(), 12);
    assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    // "default" is exactly the absent spelling.
    let key = "AKIAIOSFODNN7EXAMPLE";
    assert_eq!(
        core::scrub_secrets(key, Some("default"), None).expect("the default preset"),
        core::scrub_secrets(key, None, None).expect("the absent spelling")
    );
    // The salt changes the digest, never the head.
    let salted = core::scrub_secrets(key, None, Some("deployment")).expect("a custom salt");
    let unsalted = core::scrub_secrets(key, None, Some("")).expect("the unsalted spelling");
    let token = unsalted
        .strip_prefix("AKIA~")
        .expect("the token keeps the credential's head verbatim");
    assert_eq!(token.len(), 12);
    assert!(token.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert_ne!(salted, unsalted);
    // An empty selection is the identity.
    assert_eq!(
        core::scrub_secrets(key, Some("[]"), None).expect("an empty selection"),
        key
    );
}

#[test]
fn secret_rule_errors_are_coded() {
    assert_eq!(
        error_code(core::scrub_secrets("x", Some(r#"["no_such_rule"]"#), None)),
        "invalid_rule"
    );
    assert_eq!(
        error_code(core::scrub_secrets("x", Some("not-json"), None)),
        "invalid_json"
    );
    assert_eq!(
        error_code(core::scrub_secrets("x", Some(r#"{"rules":[]}"#), None)),
        "invalid_json"
    );
    assert_eq!(
        error_code(core::scrub_secrets("x", Some(r#"[1]"#), None)),
        "invalid_json"
    );
    assert_eq!(
        error_code(core::scrub_secrets("x", Some("legacy"), None)),
        "invalid_json"
    );
}

// --- scrub_pii ----------------------------------------------------------

#[test]
fn pii_report_spans_slice_the_input_by_utf16_code_unit() {
    let text = "🔐 contact alice@example.com";
    let report = json(
        &core::scrub_pii_report_json(text, Some(r#"["contact_email"]"#), None, None)
            .expect("a valid rule selection"),
    );
    let (start, end) = span(&report, 0);
    assert_eq!(report["spans"][0]["type"], "contact_email");
    assert_eq!(js_slice(text, start, end), "alice@example.com");
    assert_eq!(report["redacted"]["contact_email"], 1);
    assert_eq!(report["skipped"], serde_json::json!({}));
    assert_eq!(
        report["text"],
        core::scrub_pii(text, Some(r#"["contact_email"]"#), None, None).expect("the same scrub")
    );
}

#[test]
fn pii_key_families_scope_the_keys_rule_and_report_what_they_skipped() {
    let key = format!("sk-proj-{}", "a".repeat(48));
    let text = format!("leaked {key} in an error");

    // The openai family selected: the key becomes its token.
    let scrubbed = core::scrub_pii(
        &text,
        Some(r#"["api_keys"]"#),
        Some(""),
        Some(r#"["openai"]"#),
    )
    .expect("a valid family selection");
    assert!(scrubbed.starts_with("leaked sk-proj-~"));
    assert!(scrubbed.ends_with(" in an error"));

    // A different family selected: the key is detected, preserved, and
    // reported as skipped rather than silently ignored.
    let report = json(
        &core::scrub_pii_report_json(&text, Some(r#"["api_keys"]"#), Some(""), Some(r#"["aws"]"#))
            .expect("a valid family selection"),
    );
    assert_eq!(report["text"], text);
    assert_eq!(report["skipped"]["openai"], 1);
    assert_eq!(report["spans"].as_array().expect("a span list").len(), 0);

    // The span the keys rule does report slices back to the whole key.
    let report =
        json(&core::scrub_pii_report_json(&text, None, None, None).expect("the default rules"));
    let (start, end) = span(&report, 0);
    assert_eq!(report["spans"][0]["type"], "api_keys:openai");
    assert_eq!(js_slice(&text, start, end), key);
}

#[test]
fn pii_report_converts_overlapping_spans_after_multibyte_text() {
    let key = format!("sk-{}", "a".repeat(48));
    let text = format!("🔐é user@555.1234567.co.{key}");
    let report =
        json(&core::scrub_pii_report_json(&text, None, None, None).expect("the default rules"));
    let spans = report["spans"].as_array().expect("a span list");
    assert_eq!(spans.len(), 3);
    for (index, kind, matched) in [
        (0, "contact_email", "user@555.1234567.co.sk"),
        (1, "contact_phone", "555.1234567"),
        (2, "api_keys:openai", key.as_str()),
    ] {
        assert_eq!(spans[index]["type"], kind);
        let (start, end) = span(&report, index);
        assert_eq!(js_slice(&text, start, end), matched, "{kind}");
    }
}

#[test]
fn pii_rule_and_family_errors_are_coded() {
    assert_eq!(
        error_code(core::scrub_pii("x", Some(r#"["nope"]"#), None, None)),
        "invalid_rule"
    );
    assert_eq!(
        error_code(core::scrub_pii("x", None, None, Some(r#"["nope"]"#))),
        "invalid_rule"
    );
    assert_eq!(
        error_code(core::scrub_pii("x", None, None, Some("[]"))),
        "invalid_argument",
        "an empty family selection is a misconfiguration, not a no-op"
    );
    assert_eq!(
        error_code(core::scrub_pii("x", Some("default"), None, None)),
        "invalid_json",
        "the PII rules argument is a JSON array, not a bare preset word"
    );
    // A structured rule is reachable by name.
    let card = "4111111111111111";
    let scrubbed =
        core::scrub_pii(card, Some(r#"["credit_card"]"#), Some(""), None).expect("a valid rule");
    assert!(scrubbed.starts_with("cc~"), "{scrubbed}");
    // An empty selection is the identity, the Python binding's spelling.
    assert_eq!(
        core::scrub_pii("a@b.co +14155552671", Some("[]"), None, None).expect("an empty selection"),
        "a@b.co +14155552671"
    );
}

// --- scrub_log_text -----------------------------------------------------

#[test]
fn log_scrub_defaults_presets_and_selection_agree() {
    let text = "?password=x&pwd=y now";
    let default = core::scrub_log_text(text, None).expect("the default set");
    assert_eq!(default, "?password=***&pwd=*** now");
    assert_eq!(
        core::scrub_log_text(text, Some("default")).expect("the default preset"),
        default
    );
    assert_eq!(
        core::scrub_log_text(text, Some(r#"["uri_query_creds","uri_query_creds"]"#))
            .expect("a duplicate-safe selection"),
        default
    );
    assert_eq!(
        core::scrub_log_text(text, Some("[]")).expect("an empty selection"),
        text
    );
    // "all" is the default plus the truncated-PEM lane.
    let truncated = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA";
    assert_eq!(
        core::scrub_log_text(truncated, None).expect("the default set"),
        truncated
    );
    assert_eq!(
        core::scrub_log_text(truncated, Some("all")).expect("the all preset"),
        "***"
    );
}

#[test]
fn every_log_rule_name_selects_the_canonical_rule() {
    let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHc0FKW3YtV9";
    let cases = [
        ("pg_detail_lines", "x\nDETAIL: secret", "x\n"),
        ("uri_userinfo", "postgres://u:pw@h", "postgres://u:***@h"),
        ("uri_query_creds", "?password=x", "?password=***"),
        ("uri_query_creds_extended", "?sig=x", "?sig=***"),
        ("libpq_conninfo_creds", "password=x", "password=***"),
        ("secret_tokens", "AKIAIOSFODNN7EXAMPLE", "***"),
        (
            "auth_headers",
            "Authorization: Bearer abc",
            "Authorization: Bearer ***",
        ),
        ("oauth_tokens", "?access_token=x", "?access_token=***"),
        ("jwt_tokens", jwt, "***"),
        (
            "presigned_url_sigs",
            "?X-Amz-Signature=abc",
            "?X-Amz-Signature=***",
        ),
        (
            "pem_key_truncated",
            "-----BEGIN RSA PRIVATE KEY-----\nMII",
            "***",
        ),
    ];
    for (name, text, expected) in cases {
        let selection = format!(r#"["{name}"]"#);
        assert_eq!(
            core::scrub_log_text(text, Some(&selection)).expect("the binding accepts the name"),
            expected,
            "{name} selects its canonical rule"
        );
    }
}

#[test]
fn log_scrub_rule_errors_are_coded() {
    assert_eq!(
        error_code(core::scrub_log_text("x", Some(r#"["nope"]"#))),
        "invalid_rule"
    );
    assert_eq!(
        error_code(core::scrub_log_text("x", Some("nope"))),
        "invalid_json"
    );
    assert_eq!(
        error_code(core::scrub_log_text("x", Some(r#"["pw"]"#))),
        "invalid_rule"
    );
}

// --- fold / unfold ------------------------------------------------------

#[test]
fn a_non_identity_fold_carries_utf16_length_and_origins() {
    let original = "🔐\u{200B}AKIAIOSFODNN7EXAMPLE";
    let folded =
        json(&core::fold_with_offsets_json(original, Some("minimal"), None).expect("a valid mode"));
    let folded_text = folded["text"].as_str().expect("the folded text");
    assert_eq!(folded_text, "🔐AKIAIOSFODNN7EXAMPLE");
    assert_eq!(folded["utf16_length"], 22);
    // 🔐 -> source units 0,1; the key starts at source unit 3 (the dropped
    // space owns unit 2) and runs to the end.
    let mut expected = vec![0, 1];
    expected.extend(3..=22);
    assert_eq!(folded["origins"], serde_json::json!(expected));

    // The fold → scan → unfold chain: spans the report produced over the
    // folded text map back onto the original text's code units.
    let report = json(
        &core::scrub_secrets_report_json(folded_text, Some(r#"["aws_access_key"]"#), None)
            .expect("the same grammar over the folded text"),
    );
    let (start, end) = span(&report, 0);
    assert_eq!(js_slice(folded_text, start, end), "AKIAIOSFODNN7EXAMPLE");
    let mapped = json(
        &core::unfold_spans_json(&folded.to_string(), &report["spans"].to_string())
            .expect("in-bounds folded spans"),
    );
    assert_eq!(mapped[0]["type"], "aws_access_key", "extra keys survive");
    let mapped_start = mapped[0]["start"].as_u64().expect("an integer") as usize;
    let mapped_end = mapped[0]["end"].as_u64().expect("an integer") as usize;
    assert_eq!(
        js_slice(original, mapped_start, mapped_end),
        "AKIAIOSFODNN7EXAMPLE"
    );

    // The whole folded text maps back to the whole original text.
    let whole = json(
        &core::unfold_spans_json(&folded.to_string(), r#"[[0, 22]]"#).expect("the whole-text span"),
    );
    assert_eq!(whole, serde_json::json!([[0, 23]]));
}

#[test]
fn an_identity_fold_validates_bounds_without_an_origin_map() {
    let original = "🔐secret";
    let folded =
        json(&core::fold_with_offsets_json(original, Some("minimal"), None).expect("a valid mode"));
    assert_eq!(folded["text"], original);
    assert_eq!(folded["utf16_length"], 8);
    assert_eq!(folded["origins"], Value::Null);

    // Identity coordinates pass through, astral code units included.
    let mapped = json(
        &core::unfold_spans_json(&folded.to_string(), r#"[[0, 2],{"start":2,"end":8}]"#)
            .expect("in-bounds identity spans"),
    );
    assert_eq!(mapped, serde_json::json!([[0, 2], {"start": 2, "end": 8}]));
    assert_eq!(js_slice(original, 0, 2), "🔐");

    for bad in [
        r#"[[0, 9]]"#,
        r#"[[0, 0]]"#,
        r#"[[8, 8]]"#,
        r#"[[3, 2]]"#,
        r#"[[-1, 2]]"#,
        r#"[[0, -1]]"#,
    ] {
        assert_eq!(
            error_code(core::unfold_spans_json(&folded.to_string(), bad)),
            "invalid_argument",
            "{bad}"
        );
    }
}

#[test]
fn a_non_identity_fold_rejects_empty_and_out_of_bounds_spans() {
    let folded = core::fold_with_offsets_json("🔐\u{200B}secret", Some("minimal"), None)
        .expect("a valid mode");
    for bad in [
        r#"[[0, 9]]"#,
        r#"[[4, 4]]"#,
        r#"[[0, 0]]"#,
        r#"[[8, 7]]"#,
        r#"[[-1, 2]]"#,
        r#"[[0, -1]]"#,
    ] {
        assert_eq!(
            error_code(core::unfold_spans_json(&folded, bad)),
            "invalid_argument",
            "{bad}"
        );
    }
}

#[test]
fn a_non_identity_fold_maps_individual_astral_code_units() {
    let original = "x\u{200B}🔐y";
    let folded =
        json(&core::fold_with_offsets_json(original, Some("minimal"), None).expect("a valid fold"));
    assert_eq!(folded["text"], "x🔐y");
    assert_eq!(folded["origins"], serde_json::json!([0, 2, 3, 4]));

    let mapped = json(
        &core::unfold_spans_json(&folded.to_string(), r#"[[1,2],[2,3],[1,3]]"#)
            .expect("JavaScript permits spans between surrogate halves"),
    );
    assert_eq!(mapped, serde_json::json!([[2, 3], [3, 4], [2, 4]]));
    assert_eq!(js_slice(original, 2, 4), "🔐");
}

#[test]
fn unfold_rejects_malformed_and_inconsistent_documents() {
    let folded =
        core::fold_with_offsets_json("a\u{200B}b", Some("minimal"), None).expect("a valid mode");
    let good = json(&folded);
    assert_eq!(good["text"], "ab");
    assert_eq!(good["origins"], serde_json::json!([0, 2]));

    // Not JSON, not an array, not span-shaped.
    assert_eq!(
        error_code(core::unfold_spans_json("nope", "[]")),
        "invalid_json"
    );
    assert_eq!(
        error_code(core::unfold_spans_json(&folded, r#"{"start":0,"end":1}"#)),
        "invalid_json"
    );
    assert_eq!(
        error_code(core::unfold_spans_json(&folded, r#"["x"]"#)),
        "invalid_argument"
    );
    assert_eq!(
        error_code(core::unfold_spans_json(&folded, r#"[{"start":0}]"#)),
        "invalid_argument"
    );
    assert_eq!(
        error_code(core::unfold_spans_json(
            &folded,
            r#"[{"start":0,"end":1.5}]"#
        )),
        "invalid_argument"
    );
    assert_eq!(
        error_code(core::unfold_spans_json(&folded, r#"[[0,1,2]]"#)),
        "invalid_argument"
    );

    // A document whose declared length or map cannot describe its text.
    let mut tampered = good.clone();
    tampered["utf16_length"] = 3.into();
    assert_eq!(
        error_code(core::unfold_spans_json(&tampered.to_string(), "[[0,1]]")),
        "invalid_argument"
    );
    let mut tampered = good.clone();
    tampered["origins"] = serde_json::json!([0]);
    assert_eq!(
        error_code(core::unfold_spans_json(&tampered.to_string(), "[[0,1]]")),
        "invalid_argument"
    );
    let mut tampered = good.clone();
    tampered["origins"] = serde_json::json!([2, 0]);
    assert_eq!(
        error_code(core::unfold_spans_json(&tampered.to_string(), "[[0,1]]")),
        "invalid_argument"
    );
    let mut tampered = good.clone();
    tampered["extra"] = true.into();
    assert_eq!(
        error_code(core::unfold_spans_json(&tampered.to_string(), "[[0,1]]")),
        "invalid_json",
        "unknown fields fail closed"
    );
    let mut tampered = good.clone();
    tampered
        .as_object_mut()
        .expect("an object")
        .remove("origins");
    assert_eq!(
        error_code(core::unfold_spans_json(&tampered.to_string(), "[[0,1]]")),
        "invalid_json",
        "the origins field is required even when its value is null"
    );
}

#[test]
fn fold_modes_are_the_table_only_closed_set() {
    // The default mode is ascii_printable.
    assert_eq!(
        json(&core::fold_with_offsets_json("a🔐b\tc", None, None).expect("the default mode"))["text"],
        "abc"
    );
    for mode in [
        "minimal",
        "default_ignorable",
        "renderless",
        "ascii_printable",
    ] {
        core::fold_with_offsets_json("a\u{200B}b", Some(mode), None)
            .unwrap_or_else(|error| panic!("{mode}: {}", error.to_json()));
    }
    for mode in ["nfkc_invisible", "fold", "MINIMAL"] {
        assert_eq!(
            error_code(core::fold_with_offsets_json("x", Some(mode), None)),
            "invalid_mode",
            "{mode}"
        );
    }
}

#[test]
fn a_valid_cap_is_enforced_as_a_character_limit() {
    let text = "a\u{200B}b";
    let folded =
        json(&core::fold_with_offsets_json(text, Some("minimal"), Some(2)).expect("at the cap"));
    assert_eq!(folded["text"], "ab");
    assert_eq!(folded["utf16_length"], 2);
    assert_eq!(
        error_code(core::fold_with_offsets_json(text, Some("minimal"), Some(1))),
        "char_limit_exceeded"
    );
    // The cap counts folded scalars, `fold_impl`'s contract: an astral scalar
    // is one character (two UTF-16 code units, reported separately).
    let astral =
        json(&core::fold_with_offsets_json("🔐", Some("minimal"), Some(1)).expect("one scalar"));
    assert_eq!(astral["text"], "🔐");
    assert_eq!(astral["utf16_length"], 2);
    assert_eq!(
        error_code(core::fold_with_offsets_json(
            "🔐a",
            Some("minimal"),
            Some(1)
        )),
        "char_limit_exceeded"
    );
}

#[test]
fn max_chars_is_validated_before_it_reaches_the_fold() {
    let text = "abc";
    for bad in [
        -1.0,
        1.5,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        4294967296.0,
    ] {
        assert_eq!(
            error_code(core::validate_max_chars(Some(bad))),
            "invalid_argument",
            "{bad}"
        );
    }
    assert_eq!(valid_limit(core::validate_max_chars(None)), None);
    assert_eq!(valid_limit(core::validate_max_chars(Some(0.0))), Some(0));
    assert_eq!(
        valid_limit(core::validate_max_chars(Some(4294967295.0))),
        Some(u32::MAX as usize)
    );
    // A validated cap flows through the fold unchanged.
    assert_eq!(
        error_code(core::fold_with_offsets_json(
            text,
            Some("minimal"),
            valid_limit(core::validate_max_chars(Some(2.0)))
        )),
        "char_limit_exceeded"
    );
}

fn valid_limit(result: Result<Option<usize>, CoreError>) -> Option<usize> {
    result.expect("a valid limit")
}

// --- strip / ink --------------------------------------------------------

#[test]
fn strip_invisible_defaults_and_modes() {
    assert_eq!(
        core::strip_invisible("a\u{200B}b\u{2800}c", None).expect("the default mode"),
        "abc"
    );
    assert_eq!(
        core::strip_invisible("a\u{200B}b", Some("minimal")).expect("the minimal mode"),
        "ab"
    );
    assert_eq!(
        core::strip_invisible("a\u{2800}b", Some("minimal")).expect("the minimal mode"),
        "a\u{2800}b",
        "the braille blank is renderless but not default-ignorable"
    );
    for mode in ["nfkc_invisible", "nope"] {
        assert_eq!(
            error_code(core::strip_invisible("x", Some(mode))),
            "invalid_mode",
            "{mode}"
        );
    }
}

#[test]
fn has_visible_ink_answers_for_blank_and_inked_text() {
    assert!(!core::has_visible_ink(""));
    assert!(!core::has_visible_ink(" \t\n\u{200B}\u{2800}"));
    assert!(core::has_visible_ink("x"));
    assert!(core::has_visible_ink("\u{200B}🔐"));
}

// --- the export surface -------------------------------------------------

#[test]
fn the_version_export_matches_the_crate() {
    assert_eq!(tors_wasm::version(), env!("CARGO_PKG_VERSION"));
    assert!(!tors_wasm::version().is_empty());
}
