//! Behavioural tests for `tors_wasm::core` over the wire documents the
//! TypeScript layer consumes, slicing spans in UTF-16 code units.

mod common;

use serde_json::Value;
use tors_wasm::core;
use tors_wasm::error::{CoreError, ErrorCode};

use common::{assert_err, js_slice, json};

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
    // The truncated-PEM lane is opt-in: default leaves it alone, "all" scrubs it.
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
    // "default" matches absent.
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
    for (rules, expected) in [
        (r#"["no_such_rule"]"#, ErrorCode::InvalidRule),
        ("not-json", ErrorCode::InvalidJson),
        (r#"{"rules":[]}"#, ErrorCode::InvalidJson),
        (r#"[1]"#, ErrorCode::InvalidJson),
        ("legacy", ErrorCode::InvalidJson),
    ] {
        assert_err(core::scrub_secrets("x", Some(rules), None), expected);
    }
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

    let scrubbed = core::scrub_pii(
        &text,
        Some(r#"["api_keys"]"#),
        Some(""),
        Some(r#"["openai"]"#),
    )
    .expect("a valid family selection");
    assert!(scrubbed.starts_with("leaked sk-proj-~"));
    assert!(scrubbed.ends_with(" in an error"));

    // A different family selected: detected, preserved, and reported as skipped.
    let report = json(
        &core::scrub_pii_report_json(&text, Some(r#"["api_keys"]"#), Some(""), Some(r#"["aws"]"#))
            .expect("a valid family selection"),
    );
    assert_eq!(report["text"], text);
    assert_eq!(report["skipped"]["openai"], 1);
    assert_eq!(report["spans"].as_array().expect("a span list").len(), 0);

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
    assert_err(
        core::scrub_pii("x", Some(r#"["nope"]"#), None, None),
        ErrorCode::InvalidRule,
    );
    assert_err(
        core::scrub_pii("x", None, None, Some(r#"["nope"]"#)),
        ErrorCode::InvalidRule,
    );
    assert_err(
        core::scrub_pii("x", None, None, Some("[]")),
        ErrorCode::InvalidArgument,
    );
    assert_err(
        core::scrub_pii("x", Some("default"), None, None),
        ErrorCode::InvalidJson,
    );
    let scrubbed = core::scrub_pii(
        "4111111111111111",
        Some(r#"["credit_card"]"#),
        Some(""),
        None,
    )
    .expect("a valid rule");
    assert!(scrubbed.starts_with("cc~"), "{scrubbed}");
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
fn log_scrub_returns_the_one_call_fixed_point() {
    // A round's replacement can arm a later round's anchor, so the chain's
    // first round is not the fixed point: the binding must return the stable
    // value in one call, and a second call must be value-equal.
    for text in [
        // The param mask deletes the `/` that capped the userinfo user run.
        "x://u?pwd=a/b&:pw@h",
        // The quoted conninfo alternative leaves a tail the unquoted one
        // consumes: three value-changing rounds.
        "x://u?pwd='a'/b&:pw@h",
    ] {
        let once = core::scrub_log_text(text, None).expect("the default set");
        assert_eq!(once, "x://u?pwd=***&:***@h", "{text:?}");
        assert_eq!(
            core::scrub_log_text(&once, None).expect("the default set"),
            once,
            "{text:?} is stable on a second call"
        );
    }
}

#[test]
fn log_scrub_converges_for_a_single_rule_selection() {
    // The binding parses the names into the rule set, so both a one-round lane
    // and a lane that needs the loop are observable here: `uri_userinfo` alone
    // is a proven one-round fixed point, while the conninfo value grammar's
    // quoted alternative leaves a tail the unquoted one consumes next round.
    for (rules, text, expected) in [
        (
            r#"["uri_userinfo"]"#,
            "postgres://u:pw@h",
            "postgres://u:***@h",
        ),
        (r#"["uri_query_creds"]"#, "?pwd='a b'c&x=1", "?pwd=***&x=1"),
    ] {
        let once = core::scrub_log_text(text, Some(rules)).expect("the binding accepts the name");
        assert_eq!(once, expected, "{rules}");
        assert_eq!(
            core::scrub_log_text(&once, Some(rules)).expect("the binding accepts the name"),
            once,
            "{rules} is stable on a second call"
        );
    }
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
    for (rules, expected) in [
        (r#"["nope"]"#, ErrorCode::InvalidRule),
        ("nope", ErrorCode::InvalidJson),
        (r#"["pw"]"#, ErrorCode::InvalidRule),
    ] {
        assert_err(core::scrub_log_text("x", Some(rules)), expected);
    }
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
    // 🔐 -> source units 0,1; the key starts at source unit 3 (dropped space is 2).
    let mut expected = vec![0, 1];
    expected.extend(3..=22);
    assert_eq!(folded["origins"], serde_json::json!(expected));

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

    let whole = json(
        &core::unfold_spans_json(&folded.to_string(), r#"[[0, 22]]"#).expect("the whole-text span"),
    );
    assert_eq!(whole, serde_json::json!([[0, 23]]));
}

#[test]
fn identity_and_non_identity_folds_validate_span_bounds() {
    let identity_input = "🔐secret";
    let identity_raw =
        core::fold_with_offsets_json(identity_input, Some("minimal"), None).expect("a valid mode");
    let identity = json(&identity_raw);
    assert_eq!(identity["text"], identity_input);
    assert_eq!(identity["utf16_length"], 8);
    assert_eq!(identity["origins"], Value::Null);

    // Identity coordinates pass through, astral code units included.
    let mapped = json(
        &core::unfold_spans_json(&identity_raw, r#"[[0, 2],{"start":2,"end":8}]"#)
            .expect("in-bounds identity spans"),
    );
    assert_eq!(mapped, serde_json::json!([[0, 2], {"start": 2, "end": 8}]));
    assert_eq!(js_slice(identity_input, 0, 2), "🔐");

    let non_identity_raw = core::fold_with_offsets_json("🔐\u{200B}secret", Some("minimal"), None)
        .expect("a valid mode");

    for doc in [&identity_raw, &non_identity_raw] {
        for bad in [
            r#"[[0, 9]]"#,
            r#"[[0, 0]]"#,
            r#"[[4, 4]]"#,
            r#"[[8, 8]]"#,
            r#"[[3, 2]]"#,
            r#"[[8, 7]]"#,
            r#"[[-1, 2]]"#,
            r#"[[0, -1]]"#,
        ] {
            assert_err(
                core::unfold_spans_json(doc, bad),
                ErrorCode::InvalidArgument,
            );
        }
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
    assert_err(
        core::unfold_spans_json("nope", "[]"),
        ErrorCode::InvalidJson,
    );
    assert_err(
        core::unfold_spans_json(&folded, r#"{"start":0,"end":1}"#),
        ErrorCode::InvalidJson,
    );
    for bad_spans in [
        r#"["x"]"#,
        r#"[{"start":0}]"#,
        r#"[{"start":0,"end":1.5}]"#,
        r#"[[0,1,2]]"#,
    ] {
        assert_err(
            core::unfold_spans_json(&folded, bad_spans),
            ErrorCode::InvalidArgument,
        );
    }

    // Tampered length, origins length/order, unknown field, missing origins.
    let mut tampered = good.clone();
    tampered["utf16_length"] = 3.into();
    assert_err(
        core::unfold_spans_json(&tampered.to_string(), "[[0,1]]"),
        ErrorCode::InvalidArgument,
    );
    let mut tampered = good.clone();
    tampered["origins"] = serde_json::json!([0]);
    assert_err(
        core::unfold_spans_json(&tampered.to_string(), "[[0,1]]"),
        ErrorCode::InvalidArgument,
    );
    let mut tampered = good.clone();
    tampered["origins"] = serde_json::json!([2, 0]);
    assert_err(
        core::unfold_spans_json(&tampered.to_string(), "[[0,1]]"),
        ErrorCode::InvalidArgument,
    );
    let mut tampered = good.clone();
    tampered["extra"] = true.into();
    assert_err(
        core::unfold_spans_json(&tampered.to_string(), "[[0,1]]"),
        ErrorCode::InvalidJson,
    );
    let mut tampered = good.clone();
    tampered
        .as_object_mut()
        .expect("an object")
        .remove("origins");
    assert_err(
        core::unfold_spans_json(&tampered.to_string(), "[[0,1]]"),
        ErrorCode::InvalidJson,
    );
}

#[test]
fn fold_modes_are_the_table_only_closed_set() {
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
        assert_err(
            core::fold_with_offsets_json("x", Some(mode), None),
            ErrorCode::InvalidMode,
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
    assert_err(
        core::fold_with_offsets_json(text, Some("minimal"), Some(1)),
        ErrorCode::CharLimitExceeded,
    );
    // The cap counts folded scalars: an astral scalar is 1 char (2 UTF-16 code units).
    let astral =
        json(&core::fold_with_offsets_json("🔐", Some("minimal"), Some(1)).expect("one scalar"));
    assert_eq!(astral["text"], "🔐");
    assert_eq!(astral["utf16_length"], 2);
    assert_err(
        core::fold_with_offsets_json("🔐a", Some("minimal"), Some(1)),
        ErrorCode::CharLimitExceeded,
    );
}

#[test]
fn max_chars_is_validated_before_it_reaches_the_fold() {
    for bad in [
        -1.0,
        1.5,
        f64::NAN,
        f64::INFINITY,
        f64::NEG_INFINITY,
        4294967296.0,
    ] {
        assert_err(
            core::validate_max_chars(Some(bad)),
            ErrorCode::InvalidArgument,
        );
    }
    assert_eq!(valid_limit(core::validate_max_chars(None)), None);
    assert_eq!(valid_limit(core::validate_max_chars(Some(0.0))), Some(0));
    assert_eq!(
        valid_limit(core::validate_max_chars(Some(4294967295.0))),
        Some(u32::MAX as usize)
    );
    assert_err(
        core::fold_with_offsets_json(
            "abc",
            Some("minimal"),
            valid_limit(core::validate_max_chars(Some(2.0))),
        ),
        ErrorCode::CharLimitExceeded,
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
        assert_err(
            core::strip_invisible("x", Some(mode)),
            ErrorCode::InvalidMode,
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
