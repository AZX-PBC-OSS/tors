//! Behavioural tests for `tors_wasm::core` over the wire documents the
//! TypeScript layer consumes, slicing spans in UTF-16 code units.

mod common;

use serde_json::{Value, json};
use tors_wasm::core;
use tors_wasm::error::{CoreError, ErrorCode};

use common::{assert_err, js_slice, json};

/// The two opt-in bare-Bearer lanes. Every boundary case runs both, because
/// they share one scanner and differ only in the token's shape guard.
const BARE_LANES: [Option<&str>; 2] = [
    Some(r#"["bare_bearer"]"#),
    Some(r#"["bare_bearer_strict"]"#),
];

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
fn secret_hyphen_left_boundary_reports_spans_after_the_hyphen_and_blocks_underscores() {
    let aws = "AKIAIOSFODNN7EXAMPLE";
    let hf = format!("hf_{}", "a".repeat(20));

    for (lead, token, kind, head) in [
        ("-", aws, "aws_access_key", "AKIA"),
        ("build-", hf.as_str(), "huggingface_token", "hf_"),
    ] {
        let text = format!("{lead}{token}");
        let scrubbed = core::scrub_secrets(&text, None, Some("")).expect("default rules");
        assert!(
            scrubbed.starts_with(&format!("{lead}{head}~")),
            "{scrubbed}"
        );
        let report =
            json(&core::scrub_secrets_report_json(&text, None, Some("")).expect("default rules"));
        assert_eq!(report["text"], scrubbed);
        assert_eq!(report["spans"].as_array().expect("spans").len(), 1);
        assert_eq!(report["spans"][0]["type"], kind);
        let (start, end) = span(&report, 0);
        assert_eq!(start, lead.encode_utf16().count());
        assert_eq!(js_slice(&text, start, end), token);
    }

    let blocked = format!("my_{aws}");
    assert_eq!(
        core::scrub_secrets(&blocked, None, Some("")).expect("default rules"),
        blocked
    );
    let blocked_report =
        json(&core::scrub_secrets_report_json(&blocked, None, Some("")).expect("default rules"));
    assert_eq!(blocked_report["text"], blocked);
    assert_eq!(blocked_report["spans"].as_array().expect("spans").len(), 0);
}

#[test]
fn secret_guarded_gateway_bands_match_random_tails_and_leave_slugs_alone() {
    for head in ["w-", "wa-"] {
        let token = format!("{head}{}", "aA1z".repeat(8));
        let scrubbed = core::scrub_secrets(&token, None, Some("")).expect("default rules");
        assert!(scrubbed.starts_with(&format!("{head}~")), "{scrubbed}");
        let report =
            json(&core::scrub_secrets_report_json(&token, None, Some("")).expect("default rules"));
        assert_eq!(report["spans"].as_array().expect("spans").len(), 1);
        assert_eq!(report["spans"][0]["type"], "minted_token");
        assert_eq!(report["text"], scrubbed);
    }
    for slug in [
        "wa-north-west-energy-rfp-2026-annual",
        "wa-State-Department-Of-Ecology-2026",
        "wa-WashingtonStateDeptOfEcologyWaAb",
        "wa-550E8400-e29B-41D4-A716-446655440000",
        "w-0123456789abcdef0123456789abcdef",
    ] {
        assert_eq!(
            core::scrub_secrets(slug, None, Some("")).expect("default rules"),
            slug
        );
    }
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
fn pii_domestic_phone_preserves_canonical_uuids_and_redacts_adjacent_phones() {
    let uuid = "96964210-92db-4a47-b4e4-861204680757";
    // A bounded canonical UUID is opaque non-phone material: the scrub is
    // the identity and the report is empty.
    assert_eq!(
        core::scrub_pii(uuid, Some(r#"["contact_phone"]"#), Some(""), None)
            .expect("a valid rule selection"),
        uuid
    );
    let report = json(
        &core::scrub_pii_report_json(uuid, Some(r#"["contact_phone"]"#), Some(""), None)
            .expect("a valid rule selection"),
    );
    assert_eq!(report["text"], uuid);
    assert_eq!(report["spans"].as_array().expect("a span list").len(), 0);

    // An all-digit UUID tail beside a space-separated phone used to swallow
    // the phone whole; the phone now scrubs and the UUID survives. The
    // non-BMP prefix makes the reported span differ between UTF-8 byte and
    // UTF-16 code-unit offsets (4 bytes vs 2 units), so `js_slice` proves
    // the conversion rather than agreeing by accident on ASCII.
    let text = "\u{1f510} (10000000-0000-1000-0000-000012345678 415 555-2671";
    let report = json(
        &core::scrub_pii_report_json(text, Some(r#"["contact_phone"]"#), Some(""), None)
            .expect("a valid rule selection"),
    );
    let (start, end) = span(&report, 0);
    assert_eq!(report["spans"].as_array().expect("a span list").len(), 1);
    assert_eq!(report["spans"][0]["type"], "contact_phone");
    assert_eq!(js_slice(text, start, end), "415 555-2671");
    assert!(
        report["text"]
            .as_str()
            .expect("the scrubbed text")
            .starts_with("\u{1f510} (10000000-0000-1000-0000-000012345678 ~")
    );
}

#[test]
fn pii_domestic_phone_needs_a_separator_between_digits() {
    // A leading structural separator is absorbed into a real match's
    // span, but it is not a separator BETWEEN digits: the same bare
    // ten- or eleven-digit run behind `-`, `.`, `(`, or `)` is an id,
    // and the report is empty.
    for text in [
        "order-1234567890",
        "(1234567890)",
        "v.1234567890",
        "order-11234567890",
    ] {
        assert_eq!(
            core::scrub_pii(text, Some(r#"["contact_phone"]"#), Some(""), None)
                .expect("a valid rule selection"),
            text,
            "{text}"
        );
        let report = json(
            &core::scrub_pii_report_json(text, Some(r#"["contact_phone"]"#), Some(""), None)
                .expect("a valid rule selection"),
        );
        assert_eq!(
            report["spans"].as_array().expect("a span list").len(),
            0,
            "{text}"
        );
    }

    // A leading-separator spelling with separators between digits still
    // matches, and the reported UTF-16 span slices the input back to the
    // match (the non-BMP prefix makes UTF-8 bytes and UTF-16 units differ).
    let text = "\u{1f510} (415)5551234";
    let report = json(
        &core::scrub_pii_report_json(text, Some(r#"["contact_phone"]"#), Some(""), None)
            .expect("a valid rule selection"),
    );
    let (start, end) = span(&report, 0);
    assert_eq!(report["spans"].as_array().expect("a span list").len(), 1);
    assert_eq!(report["spans"][0]["type"], "contact_phone");
    assert_eq!(js_slice(text, start, end), "(415)5551234");
}

#[test]
fn pii_credit_card_preserves_commit_shas_and_redacts_clean_boundaries() {
    let commit = "commit 0f9a4111111111111111b2 merged";
    assert_eq!(
        core::scrub_pii(commit, Some(r#"["credit_card"]"#), Some(""), None)
            .expect("a valid rule selection"),
        commit
    );
    let report = json(
        &core::scrub_pii_report_json(commit, Some(r#"["credit_card"]"#), Some(""), None)
            .expect("a valid rule selection"),
    );
    assert_eq!(report["text"], commit);
    assert_eq!(report["spans"].as_array().expect("a span list").len(), 0);

    // An earlier clean group survives a letter-glued suffix, and non-ASCII
    // neighbors stay clean boundaries with UTF-16 span offsets.
    let text = "\u{1f510}卡4111 1111 1111 1111 003a";
    let report = json(
        &core::scrub_pii_report_json(text, Some(r#"["credit_card"]"#), Some(""), None)
            .expect("a valid rule selection"),
    );
    let (start, end) = span(&report, 0);
    assert_eq!(report["spans"].as_array().expect("a span list").len(), 1);
    assert_eq!(report["spans"][0]["type"], "credit_card");
    assert_eq!(js_slice(text, start, end), "4111 1111 1111 1111");
    let scrubbed = report["text"].as_str().expect("the scrubbed text");
    let token_and_tail = scrubbed
        .strip_prefix("\u{1f510}卡cc~")
        .expect("token head must start with prefix + cc~");
    let digest = token_and_tail
        .strip_suffix(" 003a")
        .expect("trailing letter-glued group must stay verbatim");
    assert_eq!(digest.len(), 12);
    assert!(
        digest
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
        "expected 12 lowercase hex chars, got {digest:?}"
    );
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
    // The full-userinfo opt-in lane: a passwordless authority masks only under the
    // default-plus-opt-in preset (`all`), never the default set, and the
    // widest mode subsumes the password-only rule.
    let passwordless = "https://token@host";
    assert_eq!(
        core::scrub_log_text(passwordless, None).expect("the default set"),
        passwordless
    );
    assert_eq!(
        core::scrub_log_text(passwordless, Some("all")).expect("the all preset"),
        "https://***@host"
    );
    assert_eq!(
        core::scrub_log_text(
            "postgres://u:pw@h",
            Some(r#"["uri_userinfo","uri_userinfo_full"]"#)
        )
        .expect("a combined userinfo selection"),
        "postgres://***@h"
    );
}

#[test]
fn log_scrub_returns_the_one_call_fixed_point() {
    // A round's replacement can arm a later round's anchor, so the chain's
    // first round is not the fixed point: the binding must return the stable
    // value in one call, and a second call must be value-equal.
    for text in [
        // The param mask deletes the `/` that capped the userinfo password run.
        "x://u:p&pwd=a/b&x@h",
        // The quoted conninfo value masks its glued tail, arming userinfo on
        // the next round: two value-changing rounds.
        "x://u:p&pwd='a'/b&x@h",
    ] {
        let once = core::scrub_log_text(text, None).expect("the default set");
        assert_eq!(once, "x://u:***@h", "{text:?}");
        assert_eq!(
            core::scrub_log_text(&once, None).expect("the default set"),
            once,
            "{text:?} is stable on a second call"
        );
    }
}

#[test]
fn log_scrub_stops_a_bare_authority_at_a_log_delimiter() {
    // The two-tier grammar at the package boundary: a bare URL followed by a
    // log field leaves the field's address for the contact-email pass, while a
    // password keeps its RFC 3986 sub-delimiters and an IPv6 host's brackets.
    for text in [
        "url=https://example.test&email=ada@example.test",
        "url=https://example.test;email=ada@example.test",
        "url=https://example.test&ts=10:00:00&email=ada@example.test",
        "url=https://example.test:8080&email=ada@example.test",
        "url=https://example.test:8080;email=ada@example.test",
        "url=https://example.test:8080,email=ada@example.test",
        "url=https://127.0.0.1:8080&email=ada@example.test",
        "url=https://localhost:8080&email=ada@example.test",
        "url=https://example.test:8080&ts=10:00:00&email=ada@example.test",
        "{'url':'https://example.test','email':'ada@example.test'}",
    ] {
        assert_eq!(
            core::scrub_log_text(text, None).expect("the default set"),
            text,
            "{text:?}"
        );
    }
    for (rules, text, want) in [
        (
            Some(r#"["uri_userinfo"]"#),
            "postgres://user:p&ss;w=d@host",
            "postgres://user:***@host",
        ),
        (
            Some(r#"["uri_userinfo_full"]"#),
            "https://token@host&email=ada@example.test",
            "https://***@host&email=ada@example.test",
        ),
        (
            Some(r#"["uri_userinfo_full"]"#),
            "https://token@host:8080&email=ada@example.test",
            "https://***@host:8080&email=ada@example.test",
        ),
        (
            Some(r#"["uri_userinfo_passwordless"]"#),
            "https://token@host:8080;email=ada@example.test",
            "https://***@host:8080;email=ada@example.test",
        ),
        // A password carrying `@` before its own port still masks whole.
        (
            Some(r#"["uri_userinfo"]"#),
            "https://u:p@S3CRET:8080&k=v@host",
            "https://u:***@host",
        ),
        (None, "http://u:p@[::1]:8080/x", "http://u:***@[::1]:8080/x"),
    ] {
        assert_eq!(
            core::scrub_log_text(text, rules).expect("a valid selection"),
            want,
            "{text:?}"
        );
    }
}

#[test]
fn log_scrub_converges_for_a_single_rule_selection() {
    // The binding parses the names into the rule set, so both a one-round lane
    // and a lane that needs the loop are observable here: each userinfo mode
    // alone is a proven one-round fixed point, while the conninfo value grammar's
    // quoted alternative leaves a tail the unquoted one consumes next round.
    for (rules, text, expected) in [
        (
            r#"["uri_userinfo"]"#,
            "postgres://u:pw@h",
            "postgres://u:***@h",
        ),
        (
            r#"["uri_userinfo"]"#,
            "postgresql://user:p@ss@host/db",
            "postgresql://user:***@host/db",
        ),
        (
            r#"["uri_userinfo"]"#,
            "postgresql://user:@hunter2@host/db",
            "postgresql://user:***@host/db",
        ),
        (
            r#"["uri_userinfo"]"#,
            "postgresql://user:pass@host/path/alice@example.com",
            "postgresql://user:***@host/path/alice@example.com",
        ),
        (
            r#"["uri_userinfo"]"#,
            "postgresql://user@contoso.com:pass@host/db",
            "postgresql://user@contoso.com:***@host/db",
        ),
        (
            r#"["uri_userinfo"]"#,
            "postgresql://user@tenant:p@ss@host/db",
            "postgresql://user@tenant:***@host/db",
        ),
        (
            r#"["uri_userinfo"]"#,
            "https://user@example.com:443",
            "https://user@example.com:443",
        ),
        (r#"["uri_userinfo"]"#, "http://a?b:c@d", "http://a?b:c@d"),
        (r#"["uri_userinfo"]"#, "http://a#b:c@d", "http://a#b:c@d"),
        (
            r#"["uri_userinfo"]"#,
            "pg://u:p\\nDETAIL:x@h')",
            "pg://u:***\\nDETAIL:x@h')",
        ),
        (
            r#"["uri_userinfo"]"#,
            "pg://u:hunter2\\n    +   | DETAIL:x@h')",
            "pg://u:***\\n    +   | DETAIL:x@h')",
        ),
        (
            r#"["uri_userinfo"]"#,
            "pg://u:hunter2\\nDETAIL:no-at')",
            "pg://u:***\\nDETAIL:no-at')",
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

    for (text, expected) in [
        ("pg://u:p\\nDETAIL:x@h')", "pg://u:***')"),
        ("pg://u:hunter2\\n    +   | DETAIL:x@h')", "pg://u:***')"),
        ("pg://u:hunter2\\n\t| DETAIL:x@h')", "pg://u:***')"),
        ("pg://u:hunter2\\nDETAIL:no-at')", "pg://u:***')"),
        ("pg://u:foo\\r\\r\\nDETAIL:x@h')", "pg://u:***')"),
        ("pg://u:pw@h\\nDETAIL:email=a@b,ssn=123')", "pg://u:***')"),
        ("pg://u:p@ss\\nDETAIL:x@h')", "pg://u:***')"),
        ("pg://u:pw@h\\nDETAIL:  Key (email)=(a@b)')", "pg://u:***')"),
        (
            "pg://u:pw@db:5432/app\\nDETAIL:  Key (email)=(a@b)')",
            "pg://u:***@db:5432/app')",
        ),
        (
            "https://example.com:8080\\nDETAIL:connection refused')",
            "https://example.com:***')",
        ),
        (
            "https://example.com:8080/api\\nDETAIL:connection refused')",
            "https://example.com:8080/api')",
        ),
    ] {
        let once = core::scrub_log_text(text, None).expect("default rules");
        assert_eq!(once, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&once, None).expect("default rules"),
            once,
            "{text:?} is stable on a second call"
        );
    }
}

#[test]
fn log_scrub_preserves_assignment_anchors_and_escaped_frames() {
    // The bare-Bearer lane never overwrites an assignment anchor or a header
    // frame, and it accepts the singly escaped repr frames the boundary set
    // used to miss: both halves of the preserved-frame contract on the WASM
    // surface.
    for (text, expected) in [
        (
            r#"Bearer access_token="my-real-oauth-secret-value""#,
            r#"Bearer access_token="my-real-oauth-secret-value""#,
        ),
        ("Bearer password= mysecret", "Bearer password= mysecret"),
        (
            "Bearer db.access_token= SECRETVALUE",
            "Bearer db.access_token= SECRETVALUE",
        ),
        (
            "Bearer svc/password= SECRETVALUE",
            "Bearer svc/password= SECRETVALUE",
        ),
        (
            "Bearer PASSWORD= SECRETVALUE",
            "Bearer PASSWORD= SECRETVALUE",
        ),
        (
            r#"{"Bearer access_token": "secret123"}"#,
            r#"{"Bearer access_token": "secret123"}"#,
        ),
        (
            r#"WWW-Authenticate: Bearer realm="admin", error="invalid_token""#,
            r#"WWW-Authenticate: Bearer realm="admin", error="invalid_token""#,
        ),
        (r#"Bearer realm=" admin""#, r#"Bearer realm=" admin""#),
        (r#"\"Bearer dG9rZW4=\""#, r#"\"Bearer ***\""#),
        ("Bearer dG9rZW4= next", "Bearer *** next"),
        (
            "curl -H 'Bearer dG9rZW4=' https://x",
            "curl -H 'Bearer ***' https://x",
        ),
    ] {
        let once = core::scrub_log_text(text, Some(r#"["bare_bearer"]"#))
            .expect("the binding accepts the rule name");
        assert_eq!(once, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&once, Some(r#"["bare_bearer"]"#))
                .expect("the binding accepts the rule name"),
            once,
            "{text:?} is stable on a second call"
        );
    }
    // The default chain stays monotonic once the opt-in lanes join it, and
    // the string presets select exactly the published rule sets.
    for (anchored, expected) in [
        (
            r#"Bearer access_token="my-real-oauth-secret-value""#,
            r#"Bearer access_token="***""#,
        ),
        (
            "Bearer db.access_token= SECRETVALUE",
            "Bearer db.access_token= ***",
        ),
        (
            "Bearer svc/password= SECRETVALUE",
            "Bearer svc/password= ***",
        ),
        ("Bearer PASSWORD= SECRETVALUE", "Bearer PASSWORD= ***"),
    ] {
        assert_eq!(
            core::scrub_log_text(anchored, None).expect("the default set"),
            expected,
            "{anchored:?}"
        );
        assert_eq!(
            core::scrub_log_text(anchored, Some("all")).expect("the all preset"),
            expected,
            "{anchored:?}"
        );
    }
    let sample = "Bearer status-secret and postgres://u:pw@h";
    assert_eq!(
        core::scrub_log_text(sample, Some("default")).expect("the default preset"),
        "Bearer status-secret and postgres://u:***@h"
    );
    assert_eq!(
        core::scrub_log_text(sample, Some("all")).expect("the all preset"),
        "Bearer *** and postgres://***@h"
    );
}

/// The four shapes callers reported leaking, on every lane the WASM module
/// ships: both bare lanes and the whole-log preset (which runs both lanes plus
/// the query rules that also see the credential).
#[test]
fn log_scrub_masks_the_reported_bare_bearer_shapes() {
    let reported = [
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer ***: token expired",
            "upstream said Bearer ***: token expired",
        ),
        (
            "retry with Bearer abc123secret!",
            "retry with Bearer ***!",
            "retry with Bearer ***!",
        ),
        ("Bearer abc123secret#", "Bearer ***#", "Bearer ***#"),
        // The whole-log preset's query lane masks the scheme as well, so the
        // reported callback URL keeps no plaintext credential at all.
        (
            "callback url=https://api.test/cb?auth=Bearer abc123secret&",
            "callback url=https://api.test/cb?auth=Bearer ***&",
            "callback url=https://api.test/cb?auth=*** ***&",
        ),
    ];
    for (text, bare_expected, all_expected) in reported {
        for rules in BARE_LANES {
            let scrubbed =
                core::scrub_log_text(text, rules).expect("the binding accepts the rule name");
            assert_eq!(scrubbed, bare_expected, "{text:?} under {rules:?}");
            assert!(
                !scrubbed.contains("abc123secret"),
                "{text:?} under {rules:?}"
            );
        }
        let scrubbed = core::scrub_log_text(text, Some("all")).expect("the all preset");
        assert_eq!(scrubbed, all_expected, "{text:?} under all");
        assert!(!scrubbed.contains("abc123secret"), "{text:?} under all");
    }

    // The default preset is unchanged: it runs neither bare lane, so the
    // unencoded-space query residual keeps the value it always did, and the
    // percent- and plus-encoded spellings still mask whole.
    assert_eq!(
        core::scrub_log_text(
            "callback url=https://api.test/cb?auth=Bearer abc123secret&",
            None
        )
        .expect("the default set"),
        "callback url=https://api.test/cb?auth=*** abc123secret&"
    );
    for encoded in ["?auth=Bearer%20abc123secret&", "?auth=Bearer+abc123secret&"] {
        assert_eq!(
            core::scrub_log_text(encoded, None).expect("the default set"),
            "?auth=***&",
            "{encoded:?}"
        );
    }

    // A correlation token is preserved by the isolated bare lanes, which is
    // what lets `scrubSecrets` output compose. The whole-log preset's
    // `auth_headers` lane already owned the same run, so it masks there.
    for text in ["Bearer AKIA~d46f248e6407!", "Bearer AKIA~d46f248e6407&"] {
        for rules in BARE_LANES {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule name"),
                text,
                "{text:?} under {rules:?}"
            );
        }
        assert_eq!(
            core::scrub_log_text(text, Some("all")).expect("the all preset"),
            "Bearer ***",
            "{text:?} under all"
        );
    }
}

#[test]
fn log_scrub_masks_bare_bearer_runs_that_end_at_punctuation_or_escaped_whitespace() {
    // Every run ends where a caller's log line put its own delimiter: a direct
    // `:` that closes the phrase, the punctuation set, a literal escaped
    // whitespace spelling, or a quote frame whose closing quote is followed by
    // one of them. A padded token carries `=` before the delimiter, so it is
    // never a `key:` anchor.
    for (text, expected) in [
        ("Bearer abc123secret:", "Bearer ***:"),
        (
            "Bearer abc123secret: token expired",
            "Bearer ***: token expired",
        ),
        ("Bearer abc123secret: ", "Bearer ***: "),
        ("Bearer abc123secret:\n", "Bearer ***:\n"),
        ("Bearer abc123secret:\\t", "Bearer ***:\\t"),
        ("Bearer abc123secret!", "Bearer ***!"),
        ("Bearer abc123secret?", "Bearer ***?"),
        ("Bearer abc123secret#", "Bearer ***#"),
        ("Bearer abc123secret&", "Bearer ***&"),
        ("Bearer abc123secret|", "Bearer ***|"),
        ("Bearer abc123secret!!", "Bearer ***!!"),
        (r"Bearer abc123secret\n", r"Bearer ***\n"),
        (r"Bearer abc123secret\r", r"Bearer ***\r"),
        (r"Bearer abc123secret\t", r"Bearer ***\t"),
        (r"Bearer abc123secret\nmore", r"Bearer ***\nmore"),
        ("Bearer YWJjMTIz==:", "Bearer ***:"),
        ("Bearer YWJjMTIz==!", "Bearer ***!"),
        (r#""Bearer abc123secret"!"#, r#""Bearer ***"!"#),
        (r#""Bearer abc123secret"&k=v"#, r#""Bearer ***"&k=v"#),
        (r#"'Bearer abc123secret'#frag"#, r#"'Bearer ***'#frag"#),
        (r#"\"Bearer abc123secret\"\n"#, r#"\"Bearer ***\"\n"#),
        (
            r#"{"msg": "retry with Bearer abc123secret!"}"#,
            r#"{"msg": "retry with Bearer ***!"}"#,
        ),
    ] {
        for rules in BARE_LANES {
            let once =
                core::scrub_log_text(text, rules).expect("the binding accepts the rule name");
            assert_eq!(once, expected, "{text:?} under {rules:?}");
            assert_eq!(
                core::scrub_log_text(&once, rules).expect("the binding accepts the rule name"),
                once,
                "{text:?} under {rules:?} is stable on a second call"
            );
        }
    }

    // A masked credential ending at each newly admitted delimiter is already
    // the fixed point: `*` is neither a token byte nor a right boundary, so the
    // delimiter alone never re-arms the scan.
    for text in [
        "Bearer ***:",
        "Bearer ***!",
        "Bearer ***?",
        "Bearer ***#",
        "Bearer ***&",
        "Bearer ***|",
        r"Bearer ***\n",
    ] {
        for rules in BARE_LANES.into_iter().chain([Some("all")]) {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule"),
                text,
                "{text:?} under {rules:?}"
            );
        }
    }
}

#[test]
fn log_scrub_keeps_urls_anchors_and_challenges_whole_at_the_widened_boundary() {
    // A colon that does not close the phrase is value content, so URLs, ports,
    // userinfo, and a key-colon-quote frame keep their text on every lane.
    // Credential-shaped, digit-free values reach the new boundary without the
    // older bare auth-header arm answering for them.
    for text in [
        "Bearer host-name:port",
        "Bearer https.long://example.com",
        "Bearer user-name:pass",
        r#"Bearer key_name:"val""#,
    ] {
        for rules in BARE_LANES.into_iter().chain([Some("default"), Some("all")]) {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule"),
                text,
                "{text:?} under {rules:?}"
            );
        }
    }

    // A colon with no whitespace after it, and a colon immediately before a
    // closing quote, are the disclosed residuals: the run keeps its text under
    // the bare lanes.
    for text in [
        "Bearer abc123secret:expired",
        r#"{"msg":"Bearer abc123secret:"}"#,
    ] {
        for rules in BARE_LANES {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule"),
                text,
                "{text:?} under {rules:?}"
            );
        }
    }

    // The bytes the boundary keeps rejecting, even when a credential-shaped run
    // precedes them.
    for text in [
        "Bearer abc123secret@example.com",
        "Bearer abc123secret%20",
        "Bearer abc123secret***",
        "Bearer abc123secret(x)",
        "Bearer abc123secret[x]",
        "Bearer abc123secret{x}",
        "Bearer abc123secret<x",
        "Bearer abc123secret$x",
        "Bearer abc123secret^x",
        "Bearer abc123secret`x`",
        r"Bearer abc123secret\x",
        "Bearer abc123secret\u{e9}",
        "Bearer abc123secret\u{1f510}",
    ] {
        for rules in BARE_LANES {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule"),
                text,
                "{text:?} under {rules:?}"
            );
        }
    }

    // A reserved colon anchor keeps its name instead of being masked as a
    // token; where a downstream lane owns the value, the full preset still
    // masks it. An underscore spelling is not the same anchor, so the
    // token-shaped name itself masks (the disclosed tradeoff).
    for (text, bare_expected, all_expected) in [
        (
            "Bearer Authorization: secret",
            "Bearer Authorization: secret",
            "Bearer Authorization: ***",
        ),
        (
            "Bearer Set-Cookie: sid=secret",
            "Bearer Set-Cookie: sid=secret",
            "Bearer Set-Cookie: ***",
        ),
        (
            "Bearer x-api-key: secret",
            "Bearer x-api-key: secret",
            "Bearer x-api-key: ***",
        ),
        (
            "Bearer access_token: secret",
            "Bearer access_token: secret",
            "Bearer access_token: ***",
        ),
        (
            "Bearer x-proxy-authorization: secret",
            "Bearer x-proxy-authorization: secret",
            "Bearer x-proxy-authorization: secret",
        ),
        (
            "Bearer my-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
            "Bearer my-proxy-authorization: secret",
        ),
        (
            "Bearer x-proxy_authorization: secret",
            "Bearer ***: secret",
            "Bearer ***: secret",
        ),
        (
            "Bearer my_authorization: secret",
            "Bearer ***: secret",
            "Bearer ***: secret",
        ),
    ] {
        for rules in BARE_LANES {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule"),
                bare_expected,
                "{text:?} under {rules:?}"
            );
        }
        assert_eq!(
            core::scrub_log_text(text, Some("all")).expect("the all preset"),
            all_expected,
            "{text:?} under all"
        );
    }

    // The expanded reservation keeps the earlier whole-log masking monotonic:
    // an `=` anchor the API-key or auth lane owns still masks its value.
    for (text, expected) in [
        ("Bearer x-api-key=!secret", "Bearer x-api-key=***"),
        ("Bearer x-api-key=secret", "Bearer x-api-key=***"),
        ("Bearer api_key= secret", "Bearer api_key= ***"),
        ("Bearer authorization= secret", "Bearer authorization= ***"),
    ] {
        for rules in BARE_LANES {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule"),
                text,
                "{text:?} under {rules:?}"
            );
        }
        assert_eq!(
            core::scrub_log_text(text, Some("all")).expect("the all preset"),
            expected,
            "{text:?} under all"
        );
    }
    assert_eq!(
        core::scrub_log_text("Bearer password=!secret", None).expect("the default set"),
        "Bearer password=***",
        "the default chain's own value grammar still masks the anchor it owns"
    );

    // A post-quote punctuation delimiter only ends a value inside the quote
    // frame the scheme opened, so an unframed challenge parameter keeps its
    // text under every lane.
    for text in [
        r#"Bearer realm="!admin""#,
        r##"Bearer realm="#1""##,
        r#"Bearer realm="&all""#,
        r#"Bearer realm="\nval""#,
        "Bearer realm=`cmd`",
        // Escaped and mismatched frames extend the plain challenge cases:
        // these values would mask if an unframed or mismatched closing quote
        // admitted the new delimiter.
        r#"Bearer abc123secret\"!"#,
        r#"\"Bearer abc123secret\'\n"#,
    ] {
        for rules in BARE_LANES.into_iter().chain([Some("default"), Some("all")]) {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the binding accepts the rule"),
                text,
                "{text:?} under {rules:?}"
            );
        }
    }
}

#[test]
fn log_scrub_masks_an_api_key_header_comma_ows_list() {
    // A bare `*api-key` value masks bare list elements across RFC 9110
    // comma-OWS separators until a terminator, while a trailing
    // whitespace-delimited logfmt field, an outer closer, or a closer-led
    // list keeps its boundary. A foreign anchor without its owning lane fails
    // closed.
    for (text, expected) in [
        // Multi-value comma-OWS lists, compact commas included.
        ("x-api-key: k1, k2", "x-api-key: ***"),
        ("x-api-key: k1,k2", "x-api-key: ***"),
        ("x-api-key: k1,\tk2", "x-api-key: ***"),
        ("x-api-key: k1, k2, k3", "x-api-key: ***"),
        ("x-api-key=k1, k2&next=1", "x-api-key=***&next=1"),
        // A trailing logfmt field stays outside the mask.
        (
            "x-api-key: k1, k2 request_id=abc",
            "x-api-key: *** request_id=abc",
        ),
        (
            "x-api-key: k1, request_id=abc",
            "x-api-key: ***, request_id=abc",
        ),
        (
            "x-api-key: k1, status = 200",
            "x-api-key: ***, status = 200",
        ),
        // `=` and `==` padding is base64 credential material, never a field.
        (
            "x-api-key: YWJjZGVm==, Z2hpamts== request_id=abc",
            "x-api-key: *** request_id=abc",
        ),
        ("x-api-key: k1, YWJjZGVm=", "x-api-key: ***"),
        ("x-api-key: k1, k2==", "x-api-key: ***"),
        // A preserved `***` or correlation token keeps traversing the list
        // across empty elements, and only an unredacted element masks.
        ("x-api-key: ***, k2", "x-api-key: ***, ***"),
        ("x-api-key: ***, , k2", "x-api-key: ***, , ***"),
        ("x-api-key: ***, , ***", "x-api-key: ***, , ***"),
        (
            "x-api-key: ***, , github~0123456789ab",
            "x-api-key: ***, , github~0123456789ab",
        ),
        (
            "x-api-key: github~abc1234def56, ***, k2",
            "x-api-key: github~abc1234def56, ***, ***",
        ),
        // A value made only of commas and whitespace keeps its own text
        // instead of fabricating a mask.
        ("x-api-key: ,", "x-api-key: ,"),
        ("x-api-key: , , ", "x-api-key: , , "),
        ("x-api-key: , request_id=abc", "x-api-key: , request_id=abc"),
        // Boundaries: an outer closer, an unowned following header (including
        // one glued to punctuation), quoted and closer-led elements, and
        // ordinary prose after a bare header name.
        ("(x-api-key: k1, k2)", "(x-api-key: ***)"),
        ("x-api-key: k1, Cookie: sid=1", "x-api-key: ***"),
        ("x-api-key: k1, |Cookie: sid=1", "x-api-key: ***"),
        (r#"x-api-key: "k1", k2"#, "x-api-key: ***"),
        (r#"x-api-key: k1, "k2", k3"#, "x-api-key: ***"),
        ("x-api-key: k1, (k2), k3", "x-api-key: ***), k3"),
        ("x-api-key: k1 )]sk-live-1", "x-api-key: ***"),
        ("x-api-key: )]sk-live-1", "x-api-key: ***"),
        (r#"x-api-key: ""secret"#, "x-api-key: ***"),
        (r#"x-api-key: ""secret, k3"#, "x-api-key: ***"),
        (r#"x-api-key: ""secret, next=1"#, "x-api-key: ***, next=1"),
        (r#"x-api-key: """"#, "x-api-key: ***"),
        ("x-api-key: , ) )SECRETMARK42", "x-api-key: ***"),
        ("x-api-key missing, retrying", "x-api-key missing, retrying"),
    ] {
        let rules = Some(r#"["api_key_headers"]"#);
        let once = core::scrub_log_text(text, rules).expect("the binding accepts the rule name");
        assert_eq!(once, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&once, rules).expect("the binding accepts the rule name"),
            once,
            "{text:?} is a fixed point"
        );
    }
}

#[test]
fn log_scrub_api_key_comma_ows_masking_stays_opt_in_and_the_strict_lane_keeps_its_own_rule() {
    let list = "x-api-key: k1, k2 request_id=abc";
    for unselected in [None, Some("default")] {
        assert_eq!(
            core::scrub_log_text(list, unselected).expect("the default chain"),
            list,
            "the lane is opt-in"
        );
    }
    for selected in [Some("all"), Some(r#"["api_key_headers"]"#)] {
        assert_eq!(
            core::scrub_log_text(list, selected).expect("the lane's own selection"),
            "x-api-key: *** request_id=abc",
            "the lane masks its list once selected"
        );
    }

    // `auth_headers_strict` keeps its own comma rule: a known scheme leaves
    // the elements after its one credential, an unknown scheme owns its whole
    // list, and a value holding no credential stays as it is.
    for (text, expected) in [
        (
            "Authorization: Bearer k1, k2",
            "Authorization: Bearer ***, k2",
        ),
        ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
        ("Authorization: ,,", "Authorization: ,,"),
    ] {
        assert_eq!(
            core::scrub_log_text(text, Some(r#"["auth_headers_strict"]"#))
                .expect("the binding accepts the rule name"),
            expected,
            "{text:?}"
        );
    }
}

#[test]
fn log_scrub_masks_punctuation_led_and_empty_quote_strict_tails() {
    let strict = Some(r#"["auth_headers_strict"]"#);
    let keys = Some(r#"["api_key_headers"]"#);
    for (rules, text, expected) in [
        (
            strict,
            "Authorization: &mac=TOPSECRET123",
            "Authorization: ***",
        ),
        (
            strict,
            "Authorization: Bearer &mac=TOPSECRET123",
            "Authorization: Bearer ***",
        ),
        (
            strict,
            "Authorization: &mac=TOPSECRET123&next=1",
            "Authorization: ***&next=1",
        ),
        (
            strict,
            "Authorization: &&mac=TOPSECRET123",
            "Authorization: ***",
        ),
        (
            strict,
            "Authorization: ; &mac=TOPSECRET123",
            "Authorization: ***",
        ),
        (
            strict,
            "Authorization: ; TOPSECRET123",
            "Authorization: ***",
        ),
        (
            Some("all"),
            "Authorization: ; TOPSECRET123",
            "Authorization: ***",
        ),
        (strict, "authorization=; TOPSECRET123", "authorization=***"),
        (
            Some("all"),
            "authorization=; TOPSECRET123",
            "authorization=***",
        ),
        (keys, "x-api-key: &mac=TOPSECRET123", "x-api-key: ***"),
        (
            strict,
            "Proxy-Authorization: ] mac=TOPSECRET123",
            "Proxy-Authorization: ***",
        ),
        (
            strict,
            "(Authorization: )) status=200",
            "(Authorization: ***",
        ),
        (
            strict,
            "Authorization: Bearer , TOPSECRET123 status=200",
            "Authorization: Bearer *** status=200",
        ),
        (strict, "Authorization: ;;", "Authorization: ;;"),
        (
            strict,
            r#"{"msg": "Authorization: ""Zq9SecretMarker"}"#,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            strict,
            r#"curl -H "Authorization: ""Zq9SecretMarker""#,
            r#"curl -H "Authorization: ***""#,
        ),
        (
            keys,
            r#"{"msg": "x-api-key: ""Zq9SecretMarker"}"#,
            r#"{"msg": "x-api-key: ***"}"#,
        ),
        (
            strict,
            r#"{"msg": "Authorization: ""&mac=TOPSECRET123"}"#,
            r#"{"msg": "Authorization: ***"}"#,
        ),
        (
            strict,
            r#"{"msg": "Authorization: Bearer ""Zq9SecretMarker"}"#,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            strict,
            r#"{"msg": "Authorization: Bearer ""&mac=TOPSECRET123"}"#,
            r#"{"msg": "Authorization: Bearer ***"}"#,
        ),
        (
            strict,
            "Authorization: \"\"&mac=TOPSECRET123",
            "Authorization: ***",
        ),
        (keys, "x-api-key: \"\"&mac=TOPSECRET123", "x-api-key: ***"),
        (
            strict,
            "Authorization: Bearer \"\"&mac=TOPSECRET123",
            "Authorization: Bearer ***",
        ),
        (
            strict,
            "Authorization: ) \"\" TOPSECRET123",
            "Authorization: ***",
        ),
        (keys, "x-api-key: ) \"\" TOPSECRET123", "x-api-key: ***"),
        (
            strict,
            "Authorization: Bearer ) \"\" TOPSECRET123",
            "Authorization: Bearer ***",
        ),
        (
            strict,
            "Authorization: ) \"\" status=200",
            "Authorization: ***",
        ),
        (keys, "x-api-key: ) \"\" status=200", "x-api-key: ***"),
        (
            strict,
            "Authorization: *** \"\" TOPSECRET123",
            "Authorization: *** ***",
        ),
        (
            keys,
            "x-api-key: *** \"\" TOPSECRET123",
            "x-api-key: *** ***",
        ),
        (
            strict,
            "Authorization: CustomScheme \"\" TOPSECRET123",
            "Authorization: ***",
        ),
        (
            strict,
            "(Authorization: ) \"\" status=200",
            "(Authorization: ) \"\" status=200",
        ),
        (strict, "Authorization: ) \"\"", "Authorization: ) \"\""),
        (
            strict,
            "Authorization: Bearer \"\" db prose",
            "Authorization: Bearer \"\" db prose",
        ),
        (
            strict,
            "Authorization: Digest &&Zq9SecretMarker",
            "Authorization: Digest ***",
        ),
        (
            strict,
            "Authorization: Hawk &:Zq9SecretMarker",
            "Authorization: Hawk ***",
        ),
        (
            strict,
            "Authorization: AWS4-HMAC-SHA256 &;Zq9SecretMarker",
            "Authorization: AWS4-HMAC-SHA256 ***",
        ),
        (
            strict,
            "Authorization: Digest ))Zq9SecretMarker",
            "Authorization: Digest ***",
        ),
        (
            strict,
            "Authorization: CustomScheme &&Zq9SecretMarker",
            "Authorization: ***",
        ),
        (
            strict,
            "Authorization: &&Zq9SecretMarker",
            "Authorization: ***",
        ),
        (keys, "x-api-key: &&Zq9SecretMarker", "x-api-key: ***"),
        (keys, "x-api-key: ))Zq9SecretMarker", "x-api-key: ***"),
    ] {
        let out = core::scrub_log_text(text, rules).expect("the binding accepts the rule");
        assert_eq!(out, expected, "{text:?} under {rules:?}");
        assert_eq!(
            core::scrub_log_text(&out, rules).expect("the binding accepts the rule"),
            out,
            "{text:?} is a fixed point"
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
        (
            "cookie_headers",
            "Cookie: sid=abc; theme=dark",
            "Cookie: ***",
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
        (
            "uri_userinfo_full",
            "https://token@host",
            "https://***@host",
        ),
        ("bare_bearer", "Bearer status-secret", "Bearer ***"),
        ("uri_query_creds_bare", "key=x", "key=***"),
        (
            "auth_headers_extended",
            "Proxy-Authorization: Basic dXNlcjpwYXNz",
            "Proxy-Authorization: Basic ***",
        ),
        (
            "uri_userinfo_passwordless",
            "postgres://worker@db:5432/prod",
            "postgres://***@db:5432/prod",
        ),
        (
            "auth_headers_strict",
            "Authorization: opaque_tok",
            "Authorization: ***",
        ),
        ("bare_bearer_strict", "Bearer 1234567890", "Bearer ***"),
        (
            "api_key_headers",
            "x-api-key: sk-live-123456",
            "x-api-key: ***",
        ),
    ];
    assert_eq!(
        cases.len(),
        tors::scrub_impl::LOG_RULES_ALL_NAMES.len(),
        "every published log rule must have a case in this table"
    );
    let case_names: std::collections::BTreeSet<&str> =
        cases.iter().map(|&(name, _, _)| name).collect();
    let expected_names: std::collections::BTreeSet<&str> = tors::scrub_impl::LOG_RULES_ALL_NAMES
        .iter()
        .copied()
        .collect();
    assert_eq!(case_names, expected_names);
    for (name, text, expected) in cases {
        let selection = format!(r#"["{name}"]"#);
        assert_eq!(
            core::scrub_log_text(text, Some(&selection)).expect("the binding accepts the name"),
            expected,
            "{name} selects its canonical rule"
        );
    }
    assert_eq!(
        core::scrub_log_text(
            "AWS_SECRET_ACCESS_KEY=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            Some(r#"["libpq_conninfo_creds"]"#),
        )
        .expect("libpq_conninfo_creds accepts aws_secret_access_key"),
        "AWS_SECRET_ACCESS_KEY=***"
    );
    assert_eq!(
        core::scrub_log_text(
            "Set-Cookie: sid=\"abc\"; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/; HttpOnly",
            None,
        )
        .expect("default rules include cookie_headers"),
        "Set-Cookie: ***"
    );
    assert_eq!(
        core::scrub_log_text("Bearer status-secret", None).expect("default rules"),
        "Bearer status-secret",
        "bare_bearer is opt-in"
    );
    assert_eq!(
        core::scrub_log_text("Bearer status-secret", Some("all")).expect("all rules"),
        "Bearer ***"
    );
    assert_eq!(
        core::scrub_log_text(
            "Authorization: Bearer short Bearer ab1234",
            Some(r#"["auth_headers","bare_bearer"]"#),
        )
        .expect("the combined auth-header pass"),
        "Authorization: Bearer *** Bearer ***"
    );
    assert_eq!(
        core::scrub_log_text(
            "Authorization: Bearer Bearer ab1234",
            Some(r#"["auth_headers","bare_bearer"]"#),
        )
        .expect("doubled-scheme auth-header pass"),
        "Authorization: Bearer *** ***"
    );
    assert_eq!(
        core::scrub_log_text("cookie: chocolate chip", None).expect("prose stays untouched"),
        "cookie: chocolate chip"
    );
}

#[test]
fn every_published_auth_scheme_masks_in_both_header_lanes() {
    // The parsed module export is the table the scanners run against, so a
    // scheme missing from it fails here rather than in a downstream lane.
    let published: Vec<String> = serde_json::from_str(
        &tors_wasm::auth_header_schemes_json().expect("the scheme table export answers"),
    )
    .expect("a JSON string array");
    assert_eq!(published.len(), 19, "the known scheme table is 19 entries");
    assert_eq!(
        published.last().map(String::as_str),
        Some("Hawk"),
        "Hawk is appended after NTLM"
    );
    for scheme in &published {
        let text = format!("Authorization: {scheme} sekretvalue123");
        let masked = format!("Authorization: {scheme} ***");
        for lane in [r#"["auth_headers_extended"]"#, r#"["auth_headers_strict"]"#] {
            assert_eq!(
                core::scrub_log_text(&text, Some(lane)).expect("the binding accepts the name"),
                masked,
                "{scheme} in {lane}"
            );
        }
    }
}

#[test]
fn the_hawk_scheme_masks_parameters_in_every_auth_lane() {
    for text in [
        r#"Authorization: Hawk id="abc""#,
        r#"Authorization: Hawk id="abc", mac="secret""#,
        "Authorization: Hawk mac=secret",
        "Authorization: Hawk abcdef123456",
        "Proxy-Authorization: Hawk mac=secret",
    ] {
        let scheme_end = text.find("Hawk").expect("a Hawk spelling") + "Hawk".len();
        let expected = format!("{} ***", &text[..scheme_end]);
        for lane in [
            None,
            Some(r#"["auth_headers"]"#),
            Some(r#"["auth_headers_extended"]"#),
            Some(r#"["auth_headers_strict"]"#),
        ] {
            assert_eq!(
                core::scrub_log_text(text, lane).expect("the binding accepts the name"),
                expected,
                "{text} in {lane:?}"
            );
        }
    }
    // Scheme-less opaque tokens remain opt-in to the extended lane.
    assert_eq!(
        core::scrub_log_text("Authorization: opaque_tok", None).expect("the default rules"),
        "Authorization: opaque_tok"
    );
    assert_eq!(
        core::scrub_log_text(
            "Authorization: opaque_tok_with_digit_123456",
            Some(r#"["auth_headers_extended"]"#)
        )
        .expect("extended rules"),
        "Authorization: ***"
    );
}

#[test]
fn non_strict_unknown_schemes_mask_the_credential_and_keep_the_scheme() {
    for (text, expected) in [
        ("Authorization: SSWS tok123", "Authorization: SSWS ***"),
        (
            "Proxy-Authorization: CustomScheme k1, k2",
            "Proxy-Authorization: CustomScheme ***",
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
            "Authorization: CustomAuthSchemeV2 token=secret",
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
            r#"{"Authorization": "AbcdefGhijKlmnop status=200"}"#,
            r#"{"Authorization": "***"}"#,
        ),
        (
            r#"{"authorization": ["SSWS tok123", "CustomScheme k1, k2"]}"#,
            r#"{"authorization": ["SSWS ***", "CustomScheme ***"]}"#,
        ),
        (
            r#"{"authorization": ["AbcdefGhijKlmnop status=200"]}"#,
            r#"{"authorization": ["***"]}"#,
        ),
        (
            r#"{"authorization": ["AbcdefGhijKlmnop ***"]}"#,
            r#"{"authorization": ["*** ***"]}"#,
        ),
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
            "Authorization: custom_scheme tok123",
            "Authorization: custom_scheme ***",
        ),
        (
            "Authorization: custom.scheme tok123",
            "Authorization: custom.scheme ***",
        ),
        (
            "Authorization: custom+scheme tok123",
            "Authorization: custom+scheme ***",
        ),
        (
            "Authorization: custom~scheme tok123",
            "Authorization: custom~scheme ***",
        ),
        (
            "Authorization: opaque_tok_with_digit_123456 tok123",
            "Authorization: ***",
        ),
        (
            "Authorization: TOKEN_ABC_12345678 tok123",
            "Authorization: ***",
        ),
    ] {
        for lane in [
            None,
            Some(r#"["auth_headers"]"#),
            Some(r#"["auth_headers_extended"]"#),
        ] {
            let out = core::scrub_log_text(text, lane).expect("the binding accepts the name");
            assert_eq!(out, expected, "{text} in {lane:?}");
            assert_eq!(
                core::scrub_log_text(&out, lane).expect("the fixed-point call"),
                out,
                "{text} in {lane:?} is not a fixed point"
            );
        }
    }
    for (rules, text, expected) in [
        (
            r#"["auth_headers"]"#,
            "Authorization: opaque_tok_with_digit_123456 :: 401",
            "Authorization: opaque_tok_with_digit_123456 :: 401",
        ),
        (
            r#"["auth_headers_extended"]"#,
            "Authorization: opaque_tok_with_digit_123456 :: 401",
            "Authorization: *** :: 401",
        ),
        (
            r#"["auth_headers_extended"]"#,
            "Authorization: TOKEN_ABC_12345678 status=200",
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_extended"]"#,
            "Authorization: AbcdefGhijKlmnop :: 401",
            "Authorization: *** :: 401",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: CustomSchemeSignature token=secret",
            "Authorization: ***",
        ),
        (
            "all",
            "Authorization: CustomSchemeSignature token=secret",
            "Authorization: ***",
        ),
        (
            "all",
            "Authorization: CustomSchemeSignature tok123 :: 401",
            "Authorization: ***",
        ),
    ] {
        let out = core::scrub_log_text(text, Some(rules)).expect("the binding accepts the name");
        assert_eq!(out, expected, "{text} under {rules}");
        assert_eq!(
            core::scrub_log_text(&out, Some(rules)).expect("the fixed-point call"),
            out,
            "{text} under {rules} is not a fixed point"
        );
    }
}

#[test]
fn known_scheme_credentials_keep_trailing_log_prose() {
    // A known scheme introduces one RFC 9110 credential, so the diagnostic
    // prose after it survives in every lane that includes the strict rule.
    for (text, expected) in [
        (
            "Authorization: Bearer super-secret-jwt db connection dropped",
            "Authorization: Bearer *** db connection dropped",
        ),
        (
            "Authorization: Digest response=deadbeef db connection dropped",
            "Authorization: Digest *** db connection dropped",
        ),
        (
            r#"Authorization: Bearer ":secret" db prose"#,
            "Authorization: Bearer *** db prose",
        ),
        (
            r#"Authorization: Bearer Token ":secret" db prose"#,
            "Authorization: Bearer *** db prose",
        ),
        (
            r#"Authorization: Hawk id="abc", mac="secret" db connection dropped"#,
            "Authorization: Hawk *** db connection dropped",
        ),
        (
            "Proxy-Authorization: Hawk id=\"abc\", mac=\"secret\" api_\u{212a}ey=hunter2",
            "Proxy-Authorization: Hawk *** api_\u{212a}ey=hunter2",
        ),
        (
            "Authorization: Bearer Token status=500",
            "Authorization: Bearer ***",
        ),
        (
            r"Authorization: Bearer Token \nNext: ok",
            r"Authorization: Bearer *** \nNext: ok",
        ),
        (
            "Authorization: Bearer abcdef123456, mac=secret",
            "Authorization: Bearer ***, mac=secret",
        ),
        (
            "Authorization: Bearer ***, next=1",
            "Authorization: Bearer ***, next=1",
        ),
        (
            "Authorization=Bearer abcdef123456&next=1",
            "Authorization=Bearer ***&next=1",
        ),
    ] {
        for lane in [
            r#"["auth_headers_strict"]"#,
            r#"["auth_headers_extended","auth_headers_strict"]"#,
            "all",
        ] {
            let once =
                core::scrub_log_text(text, Some(lane)).expect("the binding accepts the name");
            assert_eq!(once, expected, "{text} in {lane}");
            assert_eq!(
                core::scrub_log_text(&once, Some(lane)).expect("the binding accepts the name"),
                once,
                "{text} in {lane} is stable on a second call"
            );
        }
    }
    for lane in [
        r#"["auth_headers_strict"]"#,
        r#"["auth_headers_extended","auth_headers_strict"]"#,
    ] {
        let once = core::scrub_log_text("(Authorization: Bearer abcdef123456)", Some(lane))
            .expect("the binding accepts the name");
        assert_eq!(once, "(Authorization: Bearer ***)");
        assert_eq!(
            core::scrub_log_text(&once, Some(lane)).expect("the binding accepts the name"),
            once
        );
    }
    assert_eq!(
        core::scrub_log_text(
            "Authorization: Bearer abcdef123456,Cookie: sid=secret",
            Some(r#"["auth_headers_strict"]"#),
        )
        .expect("the binding accepts the name"),
        "Authorization: Bearer ***"
    );
    assert_eq!(
        core::scrub_log_text(
            "Authorization: Bearer abcdef123456,Cookie: sid=secret",
            Some("all"),
        )
        .expect("the binding accepts the preset"),
        "Authorization: Bearer ***,Cookie: ***"
    );
}

#[test]
fn known_scheme_malformed_values_still_fail_closed() {
    // The preserved prose is text after a resolved credential, never a licence
    // to leave an unparseable credential visible: an unclosed or desynced
    // quote, a closer-led value, a nested scheme, and a glued suffix mask the
    // whole value and are fixed points afterwards.
    for (text, expected) in [
        (
            r#"Authorization: Bearer "unclosed secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer ""secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer "public""secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer "secret")secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer ") "secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer "})secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer Token "})secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer Token \"\"secret"#,
            "Authorization: Bearer ***",
        ),
        ("Authorization: Bearer )secret", "Authorization: Bearer ***"),
        (
            "Authorization: Bearer }]abcdef123456",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer ) }abcdef123456",
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer \", }secret"#,
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer ) "secret""#,
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer :&&SECRETMARK42",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer Bearer 1234567890",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer Token expired",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer ***secret",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer github~abc1234def56secret",
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Hawk id="unclosed,mac="SECRET"#,
            "Authorization: Hawk ***",
        ),
        (
            r#"{"Authorization": "Bearer *** secret"}"#,
            r#"{"Authorization": "Bearer ***"}"#,
        ),
        (
            "Authorization: Bearer abcdef123456,hunter2secret",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer Token abcdef123456,hunter2secret",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer abcdef123456,mac=secret",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer abcdef123456;mac=secret",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Hawk abcdef123456,hunter2secret",
            "Authorization: Hawk ***",
        ),
        (
            "Authorization: Bearer abcdef123456)hunter2secret",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer abcdef123456]hunter2secret",
            "Authorization: Bearer ***",
        ),
        (
            r#"Authorization: Bearer abcdef123456"secret"#,
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer ***,hunter2secret",
            "Authorization: Bearer ***",
        ),
        (
            "Authorization=Bearer abcdef123456,hunter2secret&next=1",
            "Authorization=Bearer ***&next=1",
        ),
        (
            "Authorization=Bearer abcdef123456)hunter2secret&next=1",
            "Authorization=Bearer ***&next=1",
        ),
    ] {
        for lane in [
            r#"["auth_headers_strict"]"#,
            r#"["auth_headers_extended","auth_headers_strict"]"#,
            "all",
        ] {
            let once =
                core::scrub_log_text(text, Some(lane)).expect("the binding accepts the name");
            assert_eq!(once, expected, "{text} in {lane}");
            assert_eq!(
                core::scrub_log_text(&once, Some(lane)).expect("the binding accepts the name"),
                once,
                "{text} in {lane} is stable on a second call"
            );
        }
    }
}

#[test]
fn strict_auth_closer_and_quote_led_frames_preserve_genuine_empty_frames() {
    for (text, expected) in [
        (
            r#"Authorization: Bearer ), "next": 1"#,
            r#"Authorization: Bearer ), "next": 1"#,
        ),
        (
            "[(Authorization: Bearer ), (x-api-key: )]",
            "[(Authorization: Bearer ), (x-api-key: )]",
        ),
        (
            "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
            "[(Authorization: Bearer ), (Authorization: Bearer ), (Authorization: Bearer )]",
        ),
        (
            "[(Authorization: Bearer ), (x-api-key: )] status=200",
            "[(Authorization: Bearer ), (x-api-key: )] status=200",
        ),
        (
            r#"{"Authorization": "", "next": "safe"}"#,
            r#"{"Authorization": "", "next": "safe"}"#,
        ),
    ] {
        let once = core::scrub_log_text(text, Some("all")).expect("the binding accepts the name");
        assert_eq!(once, expected, "{text}");
        assert_eq!(
            core::scrub_log_text(&once, Some("all")).expect("the binding accepts the name"),
            once,
            "{text} is stable on a second call"
        );
    }
}

/// Asserts that `auth_headers_strict` masks `text` to `expected` and that the
/// masked form is its own fixed point on a second call.
#[track_caller]
fn assert_strict_masks(text: &str, expected: &str) {
    let rules = Some(r#"["auth_headers_strict"]"#);
    let once = core::scrub_log_text(text, rules).expect("the binding accepts the rule name");
    assert_eq!(once, expected, "{text:?}");
    assert_eq!(
        core::scrub_log_text(&once, rules).expect("the binding accepts the rule name"),
        once,
        "{text:?} is a fixed point"
    );
}

#[test]
fn bare_unknown_scheme_credentials_fail_closed() {
    // A value no scheme vouches for is credential material, so it masks whole.
    // An enclosing quote frame, a trailing logfmt field, a closer, a query
    // boundary, and a record tail keep their own text.
    for (text, expected) in [
        ("Authorization: opaque_tok", "Authorization: ***"),
        ("Authorization=opaque_tok", "Authorization=***"),
        (
            "Authorization=opaque_tok&next=1",
            "Authorization=***&next=1",
        ),
        (
            r#"{"authorization": "short_tok"}"#,
            r#"{"authorization": "***"}"#,
        ),
        (
            r#""authorization": "short_tok""#,
            r#""authorization": "***""#,
        ),
        (
            "Authorization: CustomScheme secret-value",
            "Authorization: ***",
        ),
        ("Authorization: my_secret_token ***", "Authorization: ***"),
        (
            "Proxy-Authorization: opaque_tok",
            "Proxy-Authorization: ***",
        ),
        ("proxy_authorization=opaque_tok", "proxy_authorization=***"),
        // The disclosed tradeoff: an unrecognized scheme word is credential
        // material, so prose behind the header name masks too.
        ("authorization: granted", "authorization: ***"),
        (
            "curl -H 'Authorization: opaque_tok' https://x",
            "curl -H 'Authorization: ***' https://x",
        ),
        // An unknown scheme's first `name=value` slot is credential material,
        // so a bare `opaque_tok status=200` masks whole.
        ("Authorization: opaque_tok status=200", "Authorization: ***"),
        ("Authorization: opaque_tok status=500", "Authorization: ***"),
        (
            r#"{"msg": "failed Authorization: opaque_tok", "level": "INFO"}"#,
            r#"{"msg": "failed Authorization: ***", "level": "INFO"}"#,
        ),
        // Every bare-value terminator leaves the following record alone.
        (
            "Authorization: opaque_tok, next=1",
            "Authorization: ***, next=1",
        ),
        ("Authorization: opaque_tok)", "Authorization: ***)"),
        (
            "Authorization: opaque_tok\r\nNext: ok",
            "Authorization: ***\r\nNext: ok",
        ),
        (
            r"Authorization: opaque_tok\nNext: ok",
            r"Authorization: ***\nNext: ok",
        ),
        (
            "Authorization: opaque_tok&next=1",
            "Authorization: ***&next=1",
        ),
        (
            "Authorization: opaque_tok] next",
            "Authorization: ***] next",
        ),
        (
            "Authorization: opaque_tok status = 200",
            "Authorization: ***",
        ),
        (
            "Authorization: opaque_tok; next=1",
            "Authorization: ***; next=1",
        ),
    ] {
        assert_strict_masks(text, expected);
    }
}

#[test]
fn unknown_scheme_credential_lists_mask_whole() {
    // An unknown scheme introduces one credential, so a comma-chained list
    // belongs to it and masks whole while a later logfmt field survives. A
    // value holding only separators has no credential to mask.
    for (text, expected) in [
        ("Authorization: CustomScheme k1, k2", "Authorization: ***"),
        (
            "Authorization: CustomScheme k1, token=secret",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme k1, status=200",
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1, msg="ok""#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme k1,msg="ok""#,
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme token=secret",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme token=secret abc==",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme k1, token=secret abc==",
            "Authorization: ***",
        ),
        (
            "Authorization=CustomScheme k1, token=secret abc==&next=1",
            "Authorization=***&next=1",
        ),
        (
            r#"Authorization: CustomScheme token="secret" abc=="#,
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme token=secret status=200",
            "Authorization: *** status=200",
        ),
        (
            "Authorization: CustomScheme k1, status=200 request_id=abc",
            "Authorization: *** request_id=abc",
        ),
        (
            "Authorization: CustomScheme k1, k2 request_id=abc",
            "Authorization: *** request_id=abc",
        ),
        ("Authorization: opaque_tok, k2", "Authorization: ***"),
        (
            "Authorization: ***, , k2 request_id=abc",
            "Authorization: ***, , *** request_id=abc",
        ),
        // Unusual but valid `tchar` scheme words are schemes too.
        ("Authorization: Custom! abcdef", "Authorization: ***"),
        ("Authorization: 123 abcdef", "Authorization: ***"),
        ("Authorization: + abcdef", "Authorization: ***"),
        ("Authorization: ~ abcdef", "Authorization: ***"),
        ("Authorization: ,,", "Authorization: ,,"),
    ] {
        assert_strict_masks(text, expected);
    }
}

#[test]
fn padded_token68_siblings_mask_on_both_header_lanes() {
    // An empty or `=`-padding-shaped `name=` token is base64 credential
    // material rather than a field, so it never terminates the value on any
    // lane. The strict lane resolves its whole credential, and the api-key
    // lane masks its whole comma-OWS list, across Authorization and x-api-key
    // spellings.
    for (lane, text, expected) in [
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: CustomScheme dXNlcjpwYXNz==",
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: CustomScheme dXNlcjpwYXNz=",
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: CustomScheme abc==",
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: CustomScheme abc== (invalid)",
            "Authorization: ***)",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: ) abc==",
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: ) abc== status=200",
            "Authorization: *** status=200",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: &abc==",
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: Bearer "unclosed abc=="#,
            "Authorization: Bearer ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: Bearer "unclosed abc== status=200"#,
            "Authorization: Bearer *** status=200",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Bearer abcdef123456)abc==",
            "Authorization: Bearer ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: *** abc==",
            "Authorization: *** ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: *** abc== msg="ok""#,
            r#"Authorization: *** *** msg="ok""#,
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: prefix abc==",
            "x-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: prefix dXNlcjpwYXNz=",
            "x-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: prefix abc== status=200",
            "x-api-key: *** status=200",
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: prefix abc== status = 200",
            "x-api-key: *** status = 200",
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: *** abc==",
            "x-api-key: *** ***",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: *** abc== msg="ok""#,
            r#"x-api-key: *** *** msg="ok""#,
        ),
    ] {
        let once = core::scrub_log_text(text, Some(lane)).expect("the binding accepts the lane");
        assert_eq!(once, expected, "{text:?} in {lane}");
        assert_eq!(
            core::scrub_log_text(&once, Some(lane)).expect("the binding accepts the lane"),
            once,
            "{text:?} in {lane} is a fixed point"
        );
    }
}

#[test]
fn unknown_scheme_guards_keep_frames_anchors_and_prefixes() {
    // The scheme scan excludes the quote and `&` bytes that frame an enclosing
    // repro/JSON string or a flattened query field, never consumes an inline
    // header or PEM anchor, and leaves an owned anchor for its own lane. A
    // preserved prefix is the already-redacted form rather than a scheme.
    for (text, expected) in [
        (
            "Error('failed Authorization: opaque_tok' status=200)",
            "Error('failed Authorization: ***' status=200)",
        ),
        ("Authorization: & status=200", "Authorization: & status=200"),
        (
            "Authorization=foo&bar token=secret",
            "Authorization=***&bar token=secret",
        ),
        (
            "Authorization: opaque_tok|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
        ),
        (
            "Authorization: opaque_tok Authorization=Bearer secret",
            "Authorization: *** Authorization=Bearer ***",
        ),
        (
            "Authorization: opaque_tok x-api-key=k1 k2",
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme access_token=secret",
            "Authorization: ***",
        ),
        (
            "Authorization: opaque_tok Cookie: sid=1",
            "Authorization: ***",
        ),
        (
            "Authorization: *** status=200",
            "Authorization: *** status=200",
        ),
        (
            "Authorization: github~abc1234def56 status=200",
            "Authorization: github~abc1234def56 status=200",
        ),
        // An empty anchor without an active owner masks as credential material.
        ("Authorization: *** x-api-key=", "Authorization: *** ***"),
        ("Authorization: opaque_tok x-api-key=", "Authorization: ***"),
        ("Authorization: *** abc=", "Authorization: *** ***"),
        // A desynchronized quote owns its glued tail, while an outer JSON or
        // repro quote still frames the record.
        (
            r#"Authorization: CustomScheme "secret""#,
            "Authorization: ***",
        ),
        ("Authorization: CustomScheme )secret", "Authorization: ***"),
        (
            r#"Authorization: CustomScheme "a"secret"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme ""secret"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme ") "secret"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme """secret"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme "token=secret"#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme "abc=="#,
            "Authorization: ***",
        ),
        (
            r#"Authorization: CustomScheme "a""secret"#,
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme token=a)secret",
            "Authorization: ***",
        ),
        ("Authorization: CustomScheme abc&", "Authorization: ***&"),
        (
            r#"Authorization: CustomScheme token="a"&secret"#,
            "Authorization: ***",
        ),
        (
            "Authorization: CustomScheme \"a\"|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
            "Authorization: ***|-----BEGIN RSA PRIVATE KEY-----\nMIIB",
        ),
        (
            r#"{"msg": "failed Authorization: CustomScheme 'a'secret", "level": "INFO"}"#,
            r#"{"msg": "failed Authorization: ***", "level": "INFO"}"#,
        ),
    ] {
        assert_strict_masks(text, expected);
    }
}

/// Asserts `rules` mask `text` to `expected`, preserve every anchor, remove every
/// secret, and leave a fixed point on a second call.
fn assert_auth_mask(
    rules: &str,
    text: &str,
    expected: &str,
    anchor: Option<&str>,
    secrets: &[&str],
) {
    let once = core::scrub_log_text(text, Some(rules))
        .unwrap_or_else(|error| panic!("{rules}: {text:?}: {}", error.to_json()));
    assert_eq!(once, expected, "{text:?} in {rules}");
    assert_eq!(
        core::scrub_log_text(&once, Some(rules)).expect("the same selection"),
        once,
        "{text:?} in {rules} is a fixed point"
    );
    if let Some(anchor) = anchor {
        assert!(
            once.contains(anchor),
            "{text:?} in {rules} lost {anchor:?}: {once:?}"
        );
    }
    for secret in secrets {
        assert!(
            !once.contains(secret),
            "{text:?} in {rules} leaked {secret:?}: {once:?}"
        );
    }
}

#[test]
fn strict_auth_combinations_preserve_active_owner_anchors() {
    let combos = [
        "all",
        r#"["auth_headers","auth_headers_strict","api_key_headers","cookie_headers","oauth_tokens"]"#,
        r#"["auth_headers_extended","auth_headers_strict","api_key_headers","cookie_headers","oauth_tokens"]"#,
    ];
    for rules in combos {
        for scheme in ["Bearer", "Token", "Basic", "DPoP"] {
            for (tail, want_tail, anchor, secret) in [
                (
                    "x-api-key: secret123",
                    "x-api-key: ***",
                    "x-api-key: ***",
                    "secret123",
                ),
                (
                    "Cookie: sid=secret123",
                    "Cookie: ***",
                    "Cookie: ***",
                    "sid=secret123",
                ),
            ] {
                let text = format!("Authorization: {scheme} {tail}");
                assert_auth_mask(
                    rules,
                    &text,
                    &format!("Authorization: {scheme} {want_tail}"),
                    Some(anchor),
                    &[secret],
                );
            }
        }
        for scheme in tors::scrub_impl::AUTH_HEADER_SCHEMES {
            for (tail, want_tail, anchor, secret) in [
                (
                    "x-api-key: secret123",
                    "x-api-key: ***",
                    "x-api-key: ***",
                    "secret123",
                ),
                (
                    "Cookie: sid=secret123",
                    "Cookie: ***",
                    "Cookie: ***",
                    "sid=secret123",
                ),
            ] {
                let text = format!("Authorization: {scheme} {tail}");
                assert_auth_mask(
                    rules,
                    &text,
                    &format!("Authorization: {scheme} {want_tail}"),
                    Some(anchor),
                    &[secret],
                );
            }
        }
        for name in [
            "Authorization",
            "Proxy-Authorization",
            "proxy_authorization",
        ] {
            let text = format!("{name}: Bearer x-api-key: secret123");
            assert_auth_mask(
                rules,
                &text,
                &format!("{name}: Bearer x-api-key: ***"),
                Some("x-api-key: ***"),
                &["secret123"],
            );
            let text = format!("{name}=Bearer x-api-key: secret123&next=1");
            assert_auth_mask(
                rules,
                &text,
                &format!("{name}=Bearer x-api-key: ***&next=1"),
                Some("x-api-key: ***&next=1"),
                &["secret123"],
            );
        }
        for (text, expected, anchor, secret) in [
            (
                "Authorization: x-api-key : secret123",
                "Authorization: x-api-key : ***",
                "x-api-key : ***",
                "secret123",
            ),
            (
                "Authorization: access_token = secret123",
                "Authorization: access_token = ***",
                "access_token = ***",
                "secret123",
            ),
            (
                "Authorization: proxy_authorization : secret123",
                "Authorization: proxy_authorization : ***",
                "proxy_authorization : ***",
                "secret123",
            ),
            (
                "Authorization: Authorization: opaque_tok",
                "Authorization: Authorization: ***",
                "Authorization: Authorization: ***",
                "opaque_tok",
            ),
            (
                "Authorization: Bearer Authorization: opaque_tok",
                "Authorization: Bearer Authorization: ***",
                "Authorization: Bearer Authorization: ***",
                "opaque_tok",
            ),
        ] {
            assert_auth_mask(rules, text, expected, Some(anchor), &[secret]);
        }
        for name in [
            "x-goog-api-key",
            "x_goog_api_key",
            "x-api-key",
            "x_api_key",
            "api-key",
            "api_key",
        ] {
            for (text, expected) in [
                (
                    format!("Authorization: {name}: secret123"),
                    format!("Authorization: {name}: ***"),
                ),
                (
                    format!("Authorization: {name}=secret123"),
                    format!("Authorization: {name}=***"),
                ),
                (
                    format!("Authorization: Bearer {name}: secret123"),
                    format!("Authorization: Bearer {name}: ***"),
                ),
            ] {
                assert_auth_mask(rules, &text, &expected, Some(&expected), &["secret123"]);
            }
        }
        for name in [
            "client_assertion",
            "clientAssertion",
            "refresh_token",
            "client_secret",
            "refreshToken",
            "access_token",
            "clientSecret",
            "accessToken",
            "id_token",
            "idToken",
        ] {
            for (text, expected) in [
                (
                    format!("Authorization: {name}: secret123"),
                    format!("Authorization: {name}: ***"),
                ),
                (
                    format!("Authorization: {name}=secret123"),
                    format!("Authorization: {name}=***"),
                ),
                (
                    format!("Authorization: Bearer {name}: secret123"),
                    format!("Authorization: Bearer {name}: ***"),
                ),
            ] {
                assert_auth_mask(rules, &text, &expected, Some(&expected), &["secret123"]);
            }
        }
    }

    for (text, expected) in [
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
        let strict_alone = core::scrub_log_text(text, Some(r#"["auth_headers_strict"]"#))
            .expect("a valid selection");
        assert_eq!(
            strict_alone, expected,
            "strict alone fails closed on an unowned anchor"
        );
        assert_eq!(
            core::scrub_log_text(text, Some(r#"["auth_headers","auth_headers_strict"]"#))
                .expect("a valid selection"),
            expected,
            "adding auth_headers without an owner keeps strict fail-closed behavior"
        );
    }
}

#[test]
fn anchor_handoffs_require_active_complete_owners() {
    let failing: &[(&str, &str, &str, &[&str])] = &[
        (
            "all",
            "x-api-key: access_token=prefix secret123",
            "x-api-key: ***",
            &["secret123"],
        ),
        (
            "all",
            "x-api-key: refresh_token=tok1 tok2",
            "x-api-key: ***",
            &["tok1", "tok2"],
        ),
        (
            "all",
            "x-api-key: access_token: prefix secret123",
            "x-api-key: ***",
            &["secret123"],
        ),
        (
            "all",
            "Authorization: access_token=prefix secret123",
            "Authorization: ***",
            &["secret123"],
        ),
        (
            "all",
            "Authorization: access_token: prefix secret123",
            "Authorization: ***",
            &["secret123"],
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Bearer access_token=prefix secret123",
            "Authorization: Bearer ***",
            &["secret123"],
        ),
        (
            "all",
            "Authorization: CustomScheme access_token=prefix secret123",
            "Authorization: ***",
            &["secret123"],
        ),
        (
            "all",
            "Authorization: opaque_tok|access_token=tok1 tok2",
            "Authorization: ***",
            &["tok1", "tok2"],
        ),
        (
            "all",
            r#"x-api-key: access_token="tok1 secret2""#,
            "x-api-key: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            r#"x-api-key: access_token="tok1" secret2"#,
            "x-api-key: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            r#"x-api-key: access_token=\"tok1\" secret2"#,
            "x-api-key: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            "x-api-key: access_token=tok1, k2",
            "x-api-key: ***",
            &["tok1", "k2"],
        ),
        (
            "all",
            "x-api-key: access_token=tok1,k2",
            "x-api-key: ***",
            &["tok1", "k2"],
        ),
        (
            "all",
            "x-api-key: access_token=tok1;secret2",
            "x-api-key: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            r#"x-api-key: access_token=tok1"secret2"#,
            "x-api-key: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            "x-api-key: access_token=, secret123",
            "x-api-key: ***",
            &["secret123"],
        ),
        (
            "all",
            "x-api-key: k1, access_token=prefix secret123",
            "x-api-key: ***",
            &["k1", "secret123"],
        ),
        (
            "all",
            "x-api-key: k1 access_token=prefix secret123",
            "x-api-key: ***",
            &["k1", "secret123"],
        ),
        (
            "all",
            "x-api-key: k1|access_token=prefix secret123",
            "x-api-key: ***",
            &["k1", "secret123"],
        ),
        (
            "all",
            "x-api-key: access_token=t1 refresh_token=t2 secret3",
            "x-api-key: ***",
            &["t1", "t2", "secret3"],
        ),
        (
            "all",
            "x-api-key: access_token=t1 refresh_token=t2 request failed",
            "x-api-key: ***",
            &["t1", "t2"],
        ),
        (
            "all",
            "x-api-key: access_token=t1;refresh_token=t2 secret3",
            "x-api-key: ***",
            &["t1", "t2", "secret3"],
        ),
        (
            "all",
            r#"x-api-key: Cookie: "sid=tok1" secret2"#,
            "x-api-key: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            r#"Authorization: Cookie: "sid=tok1" secret2"#,
            "Authorization: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            r#"x-api-key: Cookie: "sid=tok1", k2"#,
            "x-api-key: ***",
            &["tok1", "k2"],
        ),
        (
            "all",
            r#"Authorization: Cookie: \"sid=tok1\" secret2"#,
            "Authorization: ***",
            &["tok1", "secret2"],
        ),
        (
            "all",
            r#"x-api-key: Cookie: "sid=a" access_token=tok2 c"#,
            "x-api-key: ***",
            &["tok2"],
        ),
        (
            "all",
            "x-api-key: access_token=tok&secret2",
            "x-api-key: ***",
            &["secret2"],
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: Authorization: Custom secret123",
            "x-api-key: ***",
            &["secret123"],
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: Cookie: sid=secret123",
            "x-api-key: ***",
            &["sid=secret123"],
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: access_token=secret123",
            "x-api-key: ***",
            &["secret123"],
        ),
        (
            r#"["api_key_headers","auth_headers"]"#,
            "x-api-key: Authorization: Bearer secret123",
            "x-api-key: ***",
            &["secret123"],
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: x-api-key: secret123",
            "Authorization: ***",
            &["secret123"],
        ),
    ];
    for &(rules, text, expected, secrets) in failing {
        assert_auth_mask(rules, text, expected, None, secrets);
    }

    let delegating: &[(&str, &str, &str, &str, &[&str])] = &[
        (
            "all",
            "x-api-key: access_token=secret123",
            "x-api-key: access_token=***",
            "access_token=***",
            &["secret123"],
        ),
        (
            "all",
            r#"x-api-key: access_token="secret123""#,
            r#"x-api-key: access_token="***""#,
            r#"access_token="***""#,
            &["secret123"],
        ),
        (
            "all",
            "x-api-key: access_token=secret123 status=200",
            "x-api-key: access_token=*** status=200",
            "access_token=***",
            &["secret123"],
        ),
        (
            "all",
            "x-api-key: access_token=secret123, status=200",
            "x-api-key: access_token=***, status=200",
            "access_token=***",
            &["secret123"],
        ),
        (
            "all",
            "x-api-key: access_token=t1 refresh_token=t2",
            "x-api-key: access_token=*** refresh_token=***",
            "refresh_token=***",
            &["t1", "t2"],
        ),
        (
            "all",
            "x-api-key: access_token=t1 Cookie: sid=secret2",
            "x-api-key: access_token=*** Cookie: ***",
            "Cookie: ***",
            &["t1", "sid=secret2"],
        ),
        (
            "all",
            "x-api-key: access_token=s1&status=200",
            "x-api-key: access_token=***&status=200",
            "access_token=***",
            &["s1"],
        ),
        (
            "all",
            "x-api-key: access_token=s1&refresh_token=s2",
            "x-api-key: access_token=***&refresh_token=***",
            "refresh_token=***",
            &["s1", "s2"],
        ),
        (
            "all",
            "x_api_key=access_token=s1&next=1",
            "x_api_key=access_token=***&next=1",
            "access_token=***",
            &["s1"],
        ),
        (
            "all",
            "Authorization: CustomScheme access_token=secret",
            "Authorization: *** access_token=***",
            "access_token=***",
            &["secret"],
        ),
        (
            "all",
            "Authorization: opaque_tok|access_token=s1",
            "Authorization: ***|access_token=***",
            "access_token=***",
            &["opaque_tok", "s1"],
        ),
        (
            "all",
            r#"x-api-key: Cookie: "sid=tok1""#,
            r#"x-api-key: Cookie: "***""#,
            r#"Cookie: "***""#,
            &["sid=tok1"],
        ),
        (
            "all",
            r#"Authorization: Cookie: "sid=tok1" status=200"#,
            r#"Authorization: Cookie: "***" status=200"#,
            r#"Cookie: "***""#,
            &["sid=tok1"],
        ),
        (
            "all",
            r#"x-api-key: Cookie: "sid=a" access_token=tok2"#,
            r#"x-api-key: Cookie: "***" access_token=***"#,
            "access_token=***",
            &["tok2"],
        ),
        (
            r#"["api_key_headers","auth_headers_strict"]"#,
            "x-api-key: Authorization: Bearer secret123",
            "x-api-key: Authorization: Bearer ***",
            "Authorization: Bearer ***",
            &["secret123"],
        ),
        (
            r#"["api_key_headers","cookie_headers"]"#,
            "x-api-key: Cookie: sid=secret123",
            "x-api-key: Cookie: ***",
            "Cookie: ***",
            &["sid=secret123"],
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: k1, x-api-key: k2",
            "x-api-key: ***, x-api-key: ***",
            "x-api-key: ***",
            &["k1", "k2"],
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Authorization: Bearer s1",
            "Authorization: Authorization: Bearer ***",
            "Authorization: Bearer ***",
            &["s1"],
        ),
        (
            "all",
            r#"{"msg": "x-api-key: access_token=secret123", "next": "safe"}"#,
            r#"{"msg": "x-api-key: access_token=***", "next": "safe"}"#,
            "access_token=***",
            &["secret123"],
        ),
        (
            "default",
            "Authorization: Bearer access_token=s1 db connection dropped",
            "Authorization: Bearer *** db connection dropped",
            "db connection dropped",
            &["s1"],
        ),
        (
            "default",
            "Authorization: Bearer x-api-key:s1 request failed",
            "Authorization: Bearer *** request failed",
            "request failed",
            &["s1"],
        ),
        (
            "default",
            "Authorization: Bearer access_token=s1",
            "Authorization: Bearer access_token=***",
            "access_token=***",
            &["s1"],
        ),
        (
            "default",
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            "Cookie: ***",
            &["sid=secret123"],
        ),
    ];
    for &(rules, text, expected, anchor, secrets) in delegating {
        assert_auth_mask(rules, text, expected, Some(anchor), secrets);
    }

    for header in ["Cookie", "Set-Cookie"] {
        let clean = format!("x-api-key: {header}: \"sid=tok1\" access_token=tok2");
        let expected = format!("x-api-key: {header}: \"***\" access_token=***");
        assert_auth_mask(
            r#"["api_key_headers","cookie_headers","oauth_tokens"]"#,
            &clean,
            &expected,
            Some("access_token=***"),
            &["tok1", "tok2"],
        );
        let dirty = format!("x-api-key: {header}: \"sid=tok1\" secret2");
        assert_auth_mask("all", &dirty, "x-api-key: ***", None, &["tok1", "secret2"]);
    }

    for name in [
        "x-goog-api-key",
        "x_goog_api_key",
        "x-api-key",
        "x_api_key",
        "api-key",
        "api_key",
    ] {
        for delimiter in [":", "="] {
            let gated = format!("{name}{delimiter} access_token=prefix secret123");
            assert_auth_mask(
                r#"["api_key_headers","oauth_tokens"]"#,
                &gated,
                &format!("{name}{delimiter} ***"),
                None,
                &["secret123"],
            );
            let clean = format!("{name}{delimiter} access_token=secret123");
            assert_auth_mask(
                r#"["api_key_headers","oauth_tokens"]"#,
                &clean,
                &format!("{name}{delimiter} access_token=***"),
                Some("access_token=***"),
                &["secret123"],
            );
        }
        let unowned = format!("{name}: Authorization: Custom secret123");
        assert_auth_mask(
            r#"["api_key_headers"]"#,
            &unowned,
            &format!("{name}: ***"),
            None,
            &["secret123"],
        );
    }

    for name in [
        "client_assertion",
        "clientAssertion",
        "refresh_token",
        "client_secret",
        "refreshToken",
        "access_token",
        "clientSecret",
        "accessToken",
        "id_token",
        "idToken",
    ] {
        for delimiter in [":", "="] {
            let tail = format!("x-api-key: {name}{delimiter}prefix secret123");
            assert_auth_mask(
                r#"["api_key_headers","oauth_tokens"]"#,
                &tail,
                "x-api-key: ***",
                None,
                &["secret123"],
            );
            let clean = format!("x-api-key: {name}{delimiter}secret123");
            let expected = format!("x-api-key: {name}{delimiter}***");
            assert_auth_mask(
                r#"["api_key_headers","oauth_tokens"]"#,
                &clean,
                &expected,
                Some(&expected),
                &["secret123"],
            );
        }
    }
}

#[test]
fn repr_escaped_frames_mask_across_sibling_lanes_and_preserve_siblings() {
    let cases: &[(&str, &str, &str, &[&str])] = &[
        (
            r#"["auth_headers_strict"]"#,
            r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"{'payload': '{"msg": "failed Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"msg": "failed Authorization: ***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"{"hdr": "Authorization: foo\\", "next": "safe"}"#,
            r#"{"hdr": "Authorization: ***", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"curl -H "Authorization: token=\\" https://x"#,
            r#"curl -H "Authorization: ***"#,
            &[],
        ),
        (
            r#"["auth_headers_extended"]"#,
            r#"{'payload': '{"hdr": "Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"hdr": "Authorization: Digest ***", "next": "safe"}'}"#,
            &["alice", "raw-secret"],
        ),
        (
            r#"["auth_headers_extended"]"#,
            r#"{'payload': '{"msg": "failed Authorization: Digest username=\\"alice\\", response=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"msg": "failed Authorization: Digest ***", "next": "safe"}'}"#,
            &["alice", "raw-secret"],
        ),
        (
            r#"["api_key_headers"]"#,
            r#"{'payload': '{"hdr": "x-api-key: token=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"hdr": "x-api-key: ***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["api_key_headers"]"#,
            r#"{'payload': '{"x-api-key": "\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"x-api-key": "***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["cookie_headers"]"#,
            r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["cookie_headers"]"#,
            r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\"; HttpOnly; auth=\\"secret2\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#,
            &["raw-secret", "secret2"],
        ),
        (
            r#"["cookie_headers"]"#,
            r#"{'payload': '{"msg": "hdr Cookie: sid=\\"a\\", b=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"msg": "hdr Cookie: ***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["cookie_headers"]"#,
            r#"{"msg":"hdr Cookie: sid=abc\\","level":"INFO"}"#,
            r#"{"msg":"hdr Cookie: ***","level":"INFO"}"#,
            &[],
        ),
        (
            r#"["cookie_headers"]"#,
            r#"{\"Cookie\": \"sid=\\\"raw-secret\\\"\"}"#,
            r#"{\"Cookie\": \"***\"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{'payload': '{"hdr": "access_token=\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"hdr": "access_token=***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{'payload': '{"access_token": "\\"raw-secret\\"", "next": "safe"}'}"#,
            r#"{'payload': '{"access_token": "***", "next": "safe"}'}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"access_token": "secret\\", "next": "safe"}"#,
            r#"{"access_token": "***", "next": "safe"}"#,
            &["secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#""access_token": "secret\\"""#,
            r#""access_token": "***"""#,
            &["secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#""client_assertion": "\u005aabc\\\\"""#,
            r#""client_assertion": "***"""#,
            &["abc"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"access_token=\\"raw-secret\\"""#,
            r#"access_token=***""#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", \"sibling\": \"safe\", \"c\": \"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", status=200, c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true, 3, SECRET2", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***", "next": "safe"}"#,
            &["SECRET2"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true, status=200, c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true&c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true&next=1", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\", true&next=1", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true& c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true& next=1", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\", true& next=1", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true}&c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true, status=200&c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true, status=200& c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\"", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", true, status=200", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\", true, status=200", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", {\"next\": \"safe\"}, [\"nested\"]", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\", {\"next\": \"safe\"}, [\"nested\"]", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", \"safe\", true", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\", \"safe\", true", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\", [\"nested\"], true", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\", [\"nested\"], true", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\"}raw-secret", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\"]raw-secret", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\")raw-secret", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["api_key_headers","oauth_tokens"]"#,
            r#"{"hdr": "x-api-key: access_token=\"a\", status=200, c=\"raw-secret\"", "next": "safe"}"#,
            r#"{"hdr": "x-api-key: ***", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["api_key_headers","oauth_tokens"]"#,
            r#"{"hdr": "x-api-key: access_token=\"a\"}raw-secret", "next": "safe"}"#,
            r#"{"hdr": "x-api-key: ***", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["api_key_headers","oauth_tokens"]"#,
            r#"{"hdr": "x-api-key: access_token=\"a\"]raw-secret", "next": "safe"}"#,
            r#"{"hdr": "x-api-key: ***", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["api_key_headers","oauth_tokens"]"#,
            r#"{"hdr": "x-api-key: access_token=\"a\")raw-secret", "next": "safe"}"#,
            r#"{"hdr": "x-api-key: ***", "next": "safe"}"#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"raw-secret\", \"fake\": \"tail-secret", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***", "next": "safe"}"#,
            &["raw-secret", "tail-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"{"hdr": "access_token=\"a\" status=200", "next": "safe"}"#,
            r#"{"hdr": "access_token=\"***\" status=200", "next": "safe"}"#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#"\"access_token\": \"x\\\\y\" \"next\": \"safe\""#,
            r#"\"access_token\": \"***\" \"next\": \"safe\""#,
            &[],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#""\\"access_token=\\\"a\\\"}raw-secret\"""#,
            r#""\\"access_token=\\\"***\"""#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#""\\"access_token=\\\"a\\\" raw-secret\\\\\"""#,
            r#""\\"access_token=\\\"***\"""#,
            &["raw-secret"],
        ),
        (
            r#"["oauth_tokens"]"#,
            r#""\\"access_token=\\\"a\\\" status=200\"""#,
            r#""\\"access_token=\\\"***\\\" status=200\"""#,
            &[],
        ),
    ];
    for &(rules, text, expected, secrets) in cases {
        assert_auth_mask(rules, text, expected, None, secrets);
    }

    assert_auth_mask(
        r#"["auth_headers_strict"]"#,
        r#"Authorization=CustomScheme token=\\"a&b\\"&next=1"#,
        "Authorization=***&next=1",
        None,
        &["a&b"],
    );
    assert_auth_mask(
        r#"["auth_headers_strict"]"#,
        r#"Authorization: Digest username=\\"abcdef", realm=\\"x\\""#,
        "Authorization: Digest ***",
        None,
        &["abcdef"],
    );
}

#[test]
fn standalone_auth_lanes_keep_masking_anchor_shaped_values() {
    for rules in [r#"["auth_headers"]"#, r#"["auth_headers_extended"]"#] {
        for (text, secret) in [
            (
                "Authorization: Bearer Cookie:sid=secret123",
                "sid=secret123",
            ),
            ("Authorization: Bearer access_token:secret123", "secret123"),
            ("Authorization: Bearer access_token=secret123", "secret123"),
            ("Authorization: Bearer x-api-key:secret123", "secret123"),
            ("Authorization: Bearer x-api-key=secret123", "secret123"),
            (
                "Authorization: Bearer Authorization=opaque_tok",
                "opaque_tok",
            ),
        ] {
            assert_auth_mask(rules, text, "Authorization: Bearer ***", None, &[secret]);
        }
    }
    for (text, secret) in [
        ("Authorization: DPoP Cookie:sid=secret123", "sid=secret123"),
        ("Authorization: DPoP access_token:secret123", "secret123"),
        ("Authorization: DPoP x-api-key:secret123", "secret123"),
    ] {
        assert_auth_mask(
            r#"["auth_headers_extended"]"#,
            text,
            "Authorization: DPoP ***",
            None,
            &[secret],
        );
    }
    for (text, secret) in [
        ("Bearer Cookie:sid=secret123", "sid=secret123"),
        ("Bearer access_token:secret123", "secret123"),
        ("Bearer access_token=secret123", "secret123"),
    ] {
        assert_auth_mask(r#"["auth_headers"]"#, text, "Bearer ***", None, &[secret]);
    }
    for (rules, text, expected, anchor, secret) in [
        (
            r#"["auth_headers","cookie_headers"]"#,
            "Authorization: Bearer Cookie:sid=secret123",
            "Authorization: Bearer Cookie:***",
            "Cookie:***",
            "sid=secret123",
        ),
        (
            r#"["auth_headers","oauth_tokens"]"#,
            "Authorization: Bearer access_token=secret123",
            "Authorization: Bearer access_token=***",
            "access_token=***",
            "secret123",
        ),
        (
            r#"["auth_headers","api_key_headers"]"#,
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer x-api-key:***",
            "x-api-key:***",
            "secret123",
        ),
        (
            r#"["auth_headers_extended","cookie_headers"]"#,
            "Authorization: DPoP Cookie:sid=secret123",
            "Authorization: DPoP Cookie:***",
            "Cookie:***",
            "sid=secret123",
        ),
        (
            r#"["auth_headers_extended","oauth_tokens"]"#,
            "Authorization: DPoP access_token:secret123",
            "Authorization: DPoP access_token:***",
            "access_token:***",
            "secret123",
        ),
        (
            r#"["auth_headers_extended","api_key_headers"]"#,
            "Authorization: DPoP x-api-key:secret123",
            "Authorization: DPoP x-api-key:***",
            "x-api-key:***",
            "secret123",
        ),
        (
            r#"["auth_headers","cookie_headers"]"#,
            "Bearer Cookie:sid=secret123",
            "Bearer Cookie:***",
            "Cookie:***",
            "sid=secret123",
        ),
    ] {
        assert_auth_mask(rules, text, expected, Some(anchor), &[secret]);
    }
}

#[test]
fn default_chain_mid_value_pem_and_redacted_prefixes_stay_fixed_points() {
    let pem = "-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----";
    for (text, expected, anchors, secrets) in [
        (
            "Authorization: Bearer Cookie: sid=secret123",
            "Authorization: Bearer Cookie: ***",
            vec!["Cookie: ***"],
            vec!["sid=secret123"],
        ),
        (
            "Authorization: Bearer Set-Cookie: sid=secret123",
            "Authorization: Bearer Set-Cookie: ***",
            vec!["Set-Cookie: ***"],
            vec!["sid=secret123"],
        ),
        (
            "Authorization: Bearer access_token : secret123",
            "Authorization: Bearer access_token : ***",
            vec!["access_token : ***"],
            vec!["secret123"],
        ),
        (
            "Authorization: Bearer access_token = secret123",
            "Authorization: Bearer access_token = ***",
            vec!["access_token = ***"],
            vec!["secret123"],
        ),
        (
            r#"Authorization: "Bearer Cookie: sid=secret123""#,
            r#"Authorization: "Bearer Cookie: ***""#,
            vec!["Cookie: ***"],
            vec!["sid=secret123"],
        ),
        (
            "Authorization: Bearer tok|Cookie: sid=secret123",
            "Authorization: Bearer ***|Cookie: ***",
            vec!["|Cookie: ***"],
            vec!["tok", "sid=secret123"],
        ),
        (
            "Authorization: Bearer x-api-key:secret123",
            "Authorization: Bearer ***",
            vec![],
            vec!["secret123"],
        ),
        (
            "Authorization: Bearer x-api-key=secret123",
            "Authorization: Bearer ***",
            vec![],
            vec!["secret123"],
        ),
        (
            "Authorization: Bearer Authorization=opaque_tok",
            "Authorization: Bearer ***",
            vec![],
            vec!["opaque_tok"],
        ),
    ] {
        assert_auth_mask(
            "default",
            text,
            expected,
            anchors.first().copied(),
            &secrets,
        );
        for anchor in &anchors {
            assert!(
                core::scrub_log_text(text, Some("default"))
                    .expect("the default chain")
                    .contains(anchor),
                "{text:?} lost {anchor:?}"
            );
        }
    }

    for (rules, text, expected, anchor, secrets) in [
        (
            "default",
            &format!("Authorization: Bearer tok/{pem}") as &str,
            "Authorization: Bearer ***",
            None,
            vec!["tok", "BODY"],
        ),
        (
            "all",
            "Authorization: Bearer tok1234567890|x-api-key: secret123",
            "Authorization: Bearer ***|x-api-key: ***",
            Some("x-api-key: ***"),
            vec!["tok1234567890", "secret123"],
        ),
        (
            "all",
            "Authorization: Bearer x-api-key=secret123, secret456",
            "Authorization: Bearer x-api-key=***",
            Some("x-api-key=***"),
            vec!["secret123", "secret456"],
        ),
        (
            "all",
            "Authorization: CustomScheme Bearer x-api-key=secret123, secret456",
            "Authorization: *** x-api-key=***",
            Some("x-api-key=***"),
            vec!["secret123", "secret456"],
        ),
        (
            "all",
            "Authorization: Bearer ***Cookie: sid=secret123",
            "Authorization: Bearer ***Cookie: ***",
            Some("***Cookie: ***"),
            vec!["sid=secret123"],
        ),
        (
            "default",
            "Authorization: Bearer ***Cookie: sid=secret123",
            "Authorization: Bearer ***Cookie: ***",
            Some("***Cookie: ***"),
            vec!["sid=secret123"],
        ),
        (
            "all",
            "**Cookie: sid=secret123",
            "**Cookie: ***",
            Some("**Cookie: ***"),
            vec!["sid=secret123"],
        ),
        (
            "all",
            "****Cookie: sid=secret123",
            "****Cookie: ***",
            Some("****Cookie: ***"),
            vec!["sid=secret123"],
        ),
        (
            "all",
            "***x-api-key: secret123",
            "***x-api-key: ***",
            Some("***x-api-key: ***"),
            vec!["secret123"],
        ),
        (
            r#"["bare_bearer","secret_tokens"]"#,
            "Bearer abcdef123456/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
            "Bearer ***/***",
            None,
            vec!["abcdef123456", "BODY"],
        ),
        (
            r#"["bare_bearer_strict","secret_tokens"]"#,
            "Bearer abcdef123456/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
            "Bearer ***/***",
            None,
            vec!["abcdef123456", "BODY"],
        ),
        (
            r#"["bare_bearer","secret_tokens"]"#,
            "Bearer abc/-----BEGIN PRIVATE KEY-----\nBODY\n-----END PRIVATE KEY-----",
            "Bearer abc/***",
            None,
            vec!["BODY", "-----BEGIN PRIVATE KEY-----"],
        ),
    ] {
        assert_auth_mask(rules, text, expected, anchor, &secrets);
        assert!(!expected.contains("*****"), "star run grew in {expected:?}");
    }

    for rules in [r#"["auth_headers"]"#, r#"["auth_headers_extended"]"#] {
        let text = format!("Authorization: Bearer tok1234567890/{pem}");
        assert_auth_mask(
            rules,
            &text,
            &format!("Authorization: Bearer ***/{pem}"),
            Some("-----BEGIN PRIVATE KEY-----"),
            &["tok1234567890"],
        );
    }
    let long_prefix = format!("Authorization: abcdefghijklmnop1234/{pem}");
    assert_auth_mask(
        r#"["auth_headers_extended"]"#,
        &long_prefix,
        &format!("Authorization: ***/{pem}"),
        Some("-----BEGIN PRIVATE KEY-----"),
        &["abcdefghijklmnop1234"],
    );
    let short_prefix = format!("Authorization: tok1234567890/{pem}");
    assert_auth_mask(
        r#"["auth_headers_extended","secret_tokens"]"#,
        &short_prefix,
        "Authorization: tok1234567890/***",
        Some("tok1234567890"),
        &["BODY", "-----BEGIN PRIVATE KEY-----"],
    );
}

#[test]
fn legacy_auth_complement_covers_hyphen_unicode_and_outer_closers() {
    for (text, expected, anchor, secrets) in [
        (
            "X-Authorization: Bearer abc",
            "X-Authorization: Bearer ***",
            "X-Authorization: Bearer",
            vec!["abc"],
        ),
        (
            "X-Authorization: Bearer x-api-key: secret123",
            "X-Authorization: Bearer x-api-key: ***",
            "x-api-key: ***",
            vec!["secret123"],
        ),
        (
            "Authorİzation: Bearer abc",
            "Authorİzation: Bearer ***",
            "Authorİzation: Bearer",
            vec!["abc"],
        ),
        (
            "Authorızation: Bearer abc",
            "Authorızation: Bearer ***",
            "Authorızation: Bearer",
            vec!["abc"],
        ),
        (
            "proxy_authorızation: Bearer abc",
            "proxy_authorızation: Bearer ***",
            "proxy_authorızation: Bearer",
            vec!["abc"],
        ),
        (
            "Proxy-Authorization: Bearer x-api-key: secret123",
            "Proxy-Authorization: Bearer x-api-key: ***",
            "x-api-key: ***",
            vec!["secret123"],
        ),
        (
            "X-Authorization: Bearer abc|Authorization: Bearer opaque_tok",
            "X-Authorization: Bearer ***|Authorization: Bearer ***",
            "Authorization: Bearer ***",
            vec!["abc", "opaque_tok"],
        ),
        (
            "Bearer abcdefghijklmnop1|Authorization: Bearer opaque_tok",
            "Bearer ***|Authorization: Bearer ***",
            "Authorization: Bearer ***",
            vec!["abcdefghijklmnop1", "opaque_tok"],
        ),
        (
            "Authorization: Bearer *** Bearer 1234567890",
            "Authorization: Bearer *** Bearer ***",
            "Authorization: Bearer *** Bearer ***",
            vec!["1234567890"],
        ),
        (
            "Authorization: Bearer *** Token a123456789012345",
            "Authorization: Bearer *** Token ***",
            "Authorization: Bearer *** Token ***",
            vec!["a123456789012345"],
        ),
        (
            "bearer foo-bearer ab1234",
            "bearer *** ***",
            "bearer",
            vec!["foo-bearer", "ab1234"],
        ),
        (
            "(Authorization: Bearer abcdef123456)",
            "(Authorization: Bearer ***)",
            "(Authorization: Bearer ***)",
            vec!["abcdef123456"],
        ),
        (
            "(Authorization: Bearer abcdef1234567890)",
            "(Authorization: Bearer ***)",
            "(Authorization: Bearer ***)",
            vec!["abcdef1234567890"],
        ),
        (
            "Bearer abcdef1234567890éAuthorization: Bearer opaque_tok",
            "Bearer ***éAuthorization: Bearer ***",
            "éAuthorization: Bearer ***",
            vec!["abcdef1234567890", "opaque_tok"],
        ),
        (
            "Authorization: opaqueéCookie: sid=secret123",
            "Authorization: ***éCookie: ***",
            "éCookie: ***",
            vec!["sid=secret123"],
        ),
    ] {
        assert_auth_mask("all", text, expected, Some(anchor), &secrets);
    }

    for header in [
        "X-Authorization",
        "X-Forwarded-Authorization",
        "Authorİzation",
        "Authorızation",
        "proxy_authorızation",
    ] {
        let text = format!("Bearer abcdefghijklmnop1|{header}: Bearer opaque_tok");
        let expected = format!("Bearer ***|{header}: Bearer ***");
        assert_auth_mask(
            r#"["auth_headers","auth_headers_strict"]"#,
            &text,
            &expected,
            Some(&format!("{header}: Bearer ***")),
            &["abcdefghijklmnop1", "opaque_tok"],
        );
    }
}

#[test]
fn log_scrub_masks_quoted_and_mixed_strict_header_lists() {
    // Quoted and mixed strict header lists mask atomically across every API-key
    // spelling and both delimiters, while preserved prefixes, wrapper quotes,
    // escaped openers, and closer-led lists keep their documented boundaries.
    for name in [
        "x-goog-api-key",
        "x_goog_api_key",
        "x-api-key",
        "x_api_key",
        "api-key",
        "api_key",
    ] {
        for delimiter in [": ", "="] {
            let text = format!("{name}{delimiter}\"KEY_ONE\", \"KEY_TWO\"");
            let expected = format!("{name}{delimiter}***");
            let out = core::scrub_log_text(&text, Some(r#"["api_key_headers"]"#))
                .expect("the rule name is accepted");
            assert_eq!(out, expected, "{text:?}");
            assert_eq!(
                core::scrub_log_text(&out, Some(r#"["api_key_headers"]"#))
                    .expect("the rule name is accepted"),
                out,
                "{text:?} is a fixed point"
            );
        }
    }

    for (rules, text, expected) in [
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: "KEY_ONE", "KEY_TWO""#,
            "x-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: k1, "k2", k3"#,
            "x-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: k1, " secret""#,
            "x-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-goog-api-key: k1,k1; "k2","k2""#,
            "x-goog-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: "***", "KEY_TWO""#,
            r#"x-api-key: "***", ***"#,
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: "***", "***""#,
            r#"x-api-key: "***", "***""#,
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: "KEY_ONE"extra"#,
            "x-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: "KEY_ONE"extra, "KEY_TWO""#,
            "x-api-key: ***",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"curl -H 'x-api-key: "KEY_ONE"' https://x"#,
            r#"curl -H 'x-api-key: "***"' https://x"#,
        ),
        (
            r#"["api_key_headers"]"#,
            r#"curl -H 'x-api-key: "KEY_ONE", status=500' https://x"#,
            r#"curl -H 'x-api-key: "***", status=500' https://x"#,
        ),
        (
            r#"["api_key_headers"]"#,
            r#"curl -H 'x-api-key: "KEY_ONE", "KEY_TWO"' https://x"#,
            r#"curl -H 'x-api-key: ***' https://x"#,
        ),
        (
            r#"["api_key_headers"]"#,
            r#"curl -H 'x-api-key: "KEY_ONE"extra' https://x"#,
            r#"curl -H 'x-api-key: ***' https://x"#,
        ),
        (
            r#"["api_key_headers"]"#,
            r#"r'x-api-key: k1, \"k2\"'"#,
            "r'x-api-key: ***'",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"r'x-api-key: k1, \"secret'"#,
            "r'x-api-key: ***'",
        ),
        (
            r#"["api_key_headers"]"#,
            r#"r'x-api-key: k1, \"'"#,
            r#"r'x-api-key: ***, \"'"#,
        ),
        (
            r#"["api_key_headers"]"#,
            r#"x-api-key: k1, \""#,
            r#"x-api-key: ***, \""#,
        ),
        (
            r#"["api_key_headers"]"#,
            "x-api-key: k1, (k2), k3",
            "x-api-key: ***), k3",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: "KEY_ONE", "KEY_TWO""#,
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: k1, "k2""#,
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: CustomScheme k1, "k2""#,
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: CustomScheme k1, "value""#,
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: CustomScheme k1, "k2" extra_secret"#,
            "Authorization: ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: CustomScheme k1, "next": "safe"}"#,
            r#"Authorization: ***, "next": "safe"}"#,
        ),
        (
            r#"["auth_headers_strict"]"#,
            r#"Authorization: ***, "k2""#,
            "Authorization: ***, ***",
        ),
    ] {
        let once = core::scrub_log_text(text, Some(rules)).expect("the rule selection");
        assert_eq!(once, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&once, Some(rules)).expect("the rule selection"),
            once,
            "{text:?} is a fixed point"
        );
        assert!(
            !once.contains("KEY_ONE")
                && !once.contains("KEY_TWO")
                && !once.contains("extra_secret"),
            "{text:?} leaked a secret: {once:?}"
        );
    }

    let json_text = r#"{"detail": "failed x-api-key: \"KEY_ONE\", \"KEY_TWO\"", "user": "ada"}"#;
    let json_expected = r#"{"detail": "failed x-api-key: ***", "user": "ada"}"#;
    let json_out = core::scrub_log_text(json_text, Some(r#"["api_key_headers"]"#))
        .expect("the rule selection");
    assert_eq!(json_out, json_expected);
    assert_eq!(json(&json_out), json(json_expected));

    let nested_text =
        r#""{\"detail\": \"failed x-api-key: \\\"A\\\", \\\"='\\\"\", \"user\": \"ada\"}""#;
    let nested_expected = r#""{\"detail\": \"failed x-api-key: ***\", \"user\": \"ada\"}""#;
    let nested_out = core::scrub_log_text(nested_text, Some(r#"["api_key_headers"]"#))
        .expect("the rule selection");
    assert_eq!(nested_out, nested_expected);
    assert_eq!(json(&nested_out), json(nested_expected));
    assert_eq!(
        core::scrub_log_text(&nested_out, Some(r#"["api_key_headers"]"#))
            .expect("the rule selection"),
        nested_out
    );
}

#[test]
fn log_scrub_masks_comma_joined_quoted_cookies() {
    for (text, expected) in [
        (
            r#"Cookie: theme="dark", session=SECRETVALUE"#,
            "Cookie: ***",
        ),
        (r#"Cookie: a="1", b="SECRET", c=SECRET2"#, "Cookie: ***"),
        (r#"Cookie: a="foo', bar", b=SECRET"#, "Cookie: ***"),
        (
            r#"Cookie: prefs="v1", "opaque_cookie_val", session=SECRETVALUE"#,
            "Cookie: ***",
        ),
        (
            r#"Cookie: theme="dark", "user": "ada""#,
            r#"Cookie: ***, "user": "ada""#,
        ),
        (r#"Cookie: theme="dark", status=500"#, "Cookie: ***"),
        (
            "Cookie: theme=\"dark\"\r\nHost: example.com",
            "Cookie: ***\r\nHost: example.com",
        ),
        (r#"Cookie: theme="a\\", session=SECRET"#, "Cookie: ***"),
        (
            r#"Set-Cookie: a="1", b="SECRET"; Path=/"#,
            "Set-Cookie: ***",
        ),
        (
            r#"["hdr Cookie: sid=foo\\", "safe"]"#,
            r#"["hdr Cookie: ***", "safe"]"#,
        ),
    ] {
        let rules = Some(r#"["cookie_headers"]"#);
        let out = core::scrub_log_text(text, rules).expect("the rule selection");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&out, rules).expect("the rule selection"),
            out,
            "{text:?} is a fixed point"
        );
        assert!(
            !out.contains("SECRETVALUE") && !out.contains("opaque_cookie_val"),
            "{text:?} leaked: {out:?}"
        );
    }

    let json_text = r#"{"msg": "hdr Cookie: theme='dark', session=SECRET", "user": "ada"}"#;
    let json_expected = r#"{"msg": "hdr Cookie: ***", "user": "ada"}"#;
    let json_out =
        core::scrub_log_text(json_text, Some(r#"["cookie_headers"]"#)).expect("the rule selection");
    assert_eq!(json_out, json_expected);
    assert_eq!(json(&json_out), json(json_expected));

    let repr_text = r#"'{"msg": "Cookie: theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'"#;
    let repr_expected = r#"'{"msg": "Cookie: ***", "user": "ada"}'"#;
    let repr_out =
        core::scrub_log_text(repr_text, Some(r#"["cookie_headers"]"#)).expect("the rule selection");
    assert_eq!(repr_out, repr_expected);
    assert!(!repr_out.contains("SECRETMARK42"));
    assert_eq!(
        core::scrub_log_text(&repr_out, Some(r#"["cookie_headers"]"#)).expect("the rule selection"),
        repr_out
    );

    let later_text =
        r#"'{"msg": "Cookie: a=\\"1\\", theme=\\",0,\\", session=SECRETMARK42", "user": "ada"}'"#;
    let later_out = core::scrub_log_text(later_text, Some(r#"["cookie_headers"]"#))
        .expect("the rule selection");
    assert_eq!(later_out, repr_expected);
    assert!(!later_out.contains("SECRETMARK42"));
    assert_eq!(
        core::scrub_log_text(&later_out, Some(r#"["cookie_headers"]"#))
            .expect("the rule selection"),
        later_out
    );

    let trailing_text =
        r#"{'payload': '{"hdr": "Cookie: sid=\\"raw-secret\\\\\\"\\\\", "next": "safe"}'}"#;
    let trailing_expected = r#"{'payload': '{"hdr": "Cookie: ***", "next": "safe"}'}"#;
    let trailing_out = core::scrub_log_text(trailing_text, Some(r#"["cookie_headers"]"#))
        .expect("the rule selection");
    assert_eq!(trailing_out, trailing_expected);
    assert!(!trailing_out.contains("raw-secret"));
    assert_eq!(
        core::scrub_log_text(&trailing_out, Some(r#"["cookie_headers"]"#))
            .expect("the rule selection"),
        trailing_out
    );
}

#[test]
fn log_scrub_masks_serialized_header_arrays_across_lanes_and_serializers() {
    // Every header name across the five lanes masks its array string elements
    // in place, with the lane-specific prefix/prose rules intact.
    let lanes: [(&str, &[&str], &str, &str); 5] = [
        (
            "cookie_headers",
            &["set-cookie", "cookie"],
            "session=SECRETALPHA; Path=/",
            "***",
        ),
        (
            "api_key_headers",
            &[
                "x-goog-api-key",
                "x_goog_api_key",
                "x-api-key",
                "x_api_key",
                "api-key",
                "api_key",
            ],
            "SECRETALPHA",
            "***",
        ),
        (
            "auth_headers",
            &[
                "authorization",
                "proxy-authorization",
                "proxy_authorization",
            ],
            "Bearer SECRETALPHA",
            "Bearer ***",
        ),
        (
            "auth_headers_extended",
            &[
                "authorization",
                "proxy-authorization",
                "proxy_authorization",
            ],
            "DPoP SECRETALPHA",
            "DPoP ***",
        ),
        (
            "auth_headers_strict",
            &[
                "authorization",
                "proxy-authorization",
                "proxy_authorization",
            ],
            "Custom SECRETALPHA",
            "***",
        ),
    ];
    for (lane, headers, element, expected_element) in lanes {
        let rules = Some(format!("[\"{lane}\"]"));
        for header in headers {
            let text = format!(r#"{{"{header}": ["{element}"], "user": "ada"}}"#);
            let expected = format!(r#"{{"{header}": ["{expected_element}"], "user": "ada"}}"#);
            let expected_obj = json(&expected);
            let out = core::scrub_log_text(&text, rules.as_deref()).expect("the rule selection");
            assert_eq!(out, expected, "{lane} {header} {text}");
            assert_eq!(json(&out), expected_obj, "{lane} {header}");
            assert!(!out.contains("SECRETALPHA"), "{lane} {header} leaked");
            assert_eq!(
                core::scrub_log_text(&out, rules.as_deref()).expect("the rule selection"),
                out,
                "{lane} {header} is a fixed point"
            );
        }
    }

    for lane in [
        "auth_headers",
        "auth_headers_extended",
        "auth_headers_strict",
    ] {
        let rules = Some(format!("[\"{lane}\"]"));
        let text = r#"{"authorization": ["Bearer\tSECRETMARK42"], "user": "ada"}"#;
        let expected = r#"{"authorization": ["Bearer\t***"], "user": "ada"}"#;
        let out = core::scrub_log_text(text, rules.as_deref()).expect("the rule selection");
        assert_eq!(out, expected, "{lane} escaped tab");
        assert!(!out.contains("SECRETMARK42"), "{lane} escaped tab");
        assert_eq!(json(&out), json(expected), "{lane} escaped tab");
        assert_eq!(
            core::scrub_log_text(&out, rules.as_deref()).expect("the rule selection"),
            out,
            "{lane} escaped tab is a fixed point"
        );
    }

    let obj = json!({"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"});
    let expected_obj = json!({"x-api-key": ["***", "***"], "user": "ada"});
    let compact = obj.to_string();
    let expected_compact = expected_obj.to_string();
    let pretty = serde_json::to_string_pretty(&obj).expect("pretty JSON");
    let expected_pretty = serde_json::to_string_pretty(&expected_obj).expect("pretty JSON");
    let pretty_crlf = pretty.replace('\n', "\r\n");
    let expected_pretty_crlf = expected_pretty.replace('\n', "\r\n");
    let depth1 = Value::String(compact.clone()).to_string();
    let expected_depth1 = Value::String(expected_compact.clone()).to_string();
    let repr_json = format!("'{}'", compact);
    let expected_repr_json = format!("'{}'", expected_compact);
    for (serializer, text, expected, parse_json) in [
        ("compact", compact, expected_compact, true),
        ("pretty", pretty, expected_pretty, true),
        ("pretty_crlf", pretty_crlf, expected_pretty_crlf, true),
        ("depth1", depth1, expected_depth1, false),
        ("repr_json", repr_json, expected_repr_json, false),
    ] {
        let out = core::scrub_log_text(&text, Some(r#"["api_key_headers"]"#))
            .expect("the rule selection");
        assert_eq!(out, expected, "{serializer}");
        assert_eq!(
            core::scrub_log_text(&out, Some(r#"["api_key_headers"]"#)).expect("the rule selection"),
            out,
            "{serializer} is a fixed point"
        );
        if parse_json {
            assert_eq!(json(&out), expected_obj, "{serializer}");
        } else if serializer == "depth1" {
            let inner: String = serde_json::from_str(&out).expect("the nested JSON string");
            assert_eq!(json(&inner), expected_obj, "{serializer}");
        }
    }

    // A single-quoted Python repr object and the explicit deferrals keep their
    // documented outputs.
    let repr_obj = r#"{'set-cookie': ['session=SECRETALPHA; Path=/'], 'user': 'ada'}"#;
    let out =
        core::scrub_log_text(repr_obj, Some(r#"["cookie_headers"]"#)).expect("the rule selection");
    assert_eq!(out, r#"{'set-cookie': ['***'], 'user': 'ada'}"#);
    for (rules, text, expected) in [
        (
            Some("all"),
            r#"{"access_token": ["t1", "t2"]}"#,
            r#"{"access_token": ***"t1", "t2"]}"#,
        ),
        (
            Some("all"),
            "map[Set-Cookie:[x=1]]",
            "map[Set-Cookie:[x=1]]",
        ),
        (
            Some(r#"["api_key_headers"]"#),
            "x-api-key: [k1]",
            "x-api-key: ***]",
        ),
        (
            Some(r#"["api_key_headers"]"#),
            "{'x-api-key': ('k1', 'k2')}",
            "{'x-api-key': ***)}",
        ),
        (
            Some(r#"["auth_headers"]"#),
            r#"{"authorization": ["msg: Authorization: Bearer ***"]}"#,
            r#"{"authorization": ["msg: Authorization: Bearer ***"]}"#,
        ),
    ] {
        let out = core::scrub_log_text(text, rules).expect("the rule selection");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&out, rules).expect("the rule selection"),
            out,
            "{text:?} is a fixed point"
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

#[test]
fn log_uri_query_header_params_stop_at_whitespace_and_record_boundaries() {
    for name in [
        "x-goog-api-key",
        "x_goog_api_key",
        "x-api-key",
        "x_api_key",
        "api-key",
        "api_key",
    ] {
        let text = format!("GET https://x/v1?{name}=tok_secret rejected");
        let expected = format!("GET https://x/v1?{name}=*** rejected");
        for rules in [Some(r#"["api_key_headers"]"#), Some("all")] {
            let out = core::scrub_log_text(&text, rules).expect("the scrub runs");
            assert_eq!(out, expected, "{name} in {rules:?}");
            assert_eq!(
                core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
                out,
                "{name} in {rules:?} is a fixed point"
            );
        }
    }
    for name in [
        "proxy-authorization",
        "proxy_authorization",
        "authorization",
    ] {
        for (text, expected) in [
            (
                format!("GET https://x/v1?{name}=tok_secret rejected"),
                format!("GET https://x/v1?{name}=***"),
            ),
            (
                format!("GET https://x/v1?{name}=CustomScheme SECRETVALUE"),
                format!("GET https://x/v1?{name}=***"),
            ),
            (
                format!("GET https://x/v1?{name}=Bearer tok123 rejected"),
                format!("GET https://x/v1?{name}=Bearer *** rejected"),
            ),
        ] {
            for rules in [Some(r#"["auth_headers_strict"]"#), Some("all")] {
                let out = core::scrub_log_text(&text, rules).expect("the scrub runs");
                assert_eq!(out, expected, "{name} in {rules:?}");
                assert_eq!(
                    core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
                    out,
                    "{name} in {rules:?} is a fixed point"
                );
            }
        }
    }
    for (text, rules, expected) in [
        (
            "GET https://x/v1?x-api-key=tok_secret (401 Unauthorized)",
            Some("all"),
            "GET https://x/v1?x-api-key=*** (401 Unauthorized)",
        ),
        (
            "GET https://x/v1?api_key=S \"401 Unauthorized\"",
            Some(r#"["api_key_headers"]"#),
            "GET https://x/v1?api_key=*** \"401 Unauthorized\"",
        ),
        (
            "GET https://x/v1?authorization=Bearer%20tok_secret rejected",
            Some(r#"["auth_headers_strict"]"#),
            "GET https://x/v1?authorization=***",
        ),
        (
            "GET https://x/v1?authorization=Bearer tok123 rejected",
            Some(r#"["auth_headers_strict"]"#),
            "GET https://x/v1?authorization=Bearer *** rejected",
        ),
        (
            "GET https://x/v1?authorization=Bearer tok123\\trejected",
            Some(r#"["auth_headers_strict"]"#),
            "GET https://x/v1?authorization=Bearer ***\\trejected",
        ),
        (
            "GET https://x/v1?authorization=Bearer tok123\trejected",
            Some(r#"["auth_headers_strict"]"#),
            "GET https://x/v1?authorization=Bearer ***\trejected",
        ),
        (
            "GET https://x/v1?api_key=tok, retrying",
            Some(r#"["api_key_headers"]"#),
            "GET https://x/v1?api_key=***, retrying",
        ),
        (
            "GET https://x/v1?api_key=tok; retrying",
            Some(r#"["api_key_headers"]"#),
            "GET https://x/v1?api_key=***; retrying",
        ),
        (
            "GET https://x/v1?api_key=tok1,tok2 rejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x/v1?api_key=*** rejected",
        ),
        (
            "GET https://x/v1?api_key=tok1;tok2 rejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x/v1?api_key=*** rejected",
        ),
        (
            "(...?api_key=tok) rejected",
            Some(r#"["api_key_headers"]"#),
            "(...?api_key=***) rejected",
        ),
        (
            "GET https://x?api_key=S\\trejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x?api_key=***\\trejected",
        ),
        (
            "GET https://x?api_key=S\\\\trejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x?api_key=***",
        ),
        (
            "GET https://x?api_key=S\u{00a0}rejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x?api_key=***\u{00a0}rejected",
        ),
        (
            "?api_key=\u{00a0}secret trailing",
            Some(r#"["api_key_headers"]"#),
            "?api_key=\u{00a0}*** trailing",
        ),
        (
            "?authorization=\u{00a0}Bearer tok123 rejected",
            Some(r#"["auth_headers_strict"]"#),
            "?authorization=\u{00a0}Bearer *** rejected",
        ),
        (
            "GET https://x?api_key=\u{00a0}\"secret\" rejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x?api_key=\u{00a0}\"***\" rejected",
        ),
        (
            "curl -H 'GET https://x?api_key=\u{00a0}secret' https://y",
            Some("all"),
            "curl -H 'GET https://x?api_key=\u{00a0}***' https://y",
        ),
        (
            "GET https://x?api_key= rejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x?api_key= ***",
        ),
        (
            "?api_key= secret trailing",
            Some(r#"["api_key_headers"]"#),
            "?api_key= *** trailing",
        ),
        (
            "?api_key=&next=1",
            Some(r#"["api_key_headers"]"#),
            "?api_key=&next=1",
        ),
        (
            "?api_key=) rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=) rejected",
        ),
        (
            "?api_key=; rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=; rejected",
        ),
        (
            "?api_key=, rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=, rejected",
        ),
        (
            "?api_key=)secret rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=*** rejected",
        ),
        (
            "?api_key=;secret rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=*** rejected",
        ),
        (
            "?api_key=*** rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=*** rejected",
        ),
        (
            "?api_key=***,secret rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=***,*** rejected",
        ),
        (
            "?api_key=***;secret rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=***;*** rejected",
        ),
        (
            "?api_key=***)secret rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=***)*** rejected",
        ),
        (
            "?api_key=***\"secret\" rejected",
            Some(r#"["api_key_headers"]"#),
            "?api_key=*** rejected",
        ),
        (
            "GET https://x?api_key=abc\"def123 rejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x?api_key=*** rejected",
        ),
        (
            "GET https://x?api_key=abc)def123 rejected",
            Some(r#"["api_key_headers"]"#),
            "GET https://x?api_key=*** rejected",
        ),
        (
            "GET https://x?api_key=\"a&token=secret\" rejected",
            Some("all"),
            "GET https://x?api_key=\"***\" rejected",
        ),
        (
            "GET https://x?api_key=\"tok_secret\"SECRETMARK rejected",
            Some("all"),
            "GET https://x?api_key=*** rejected",
        ),
        (
            "GET https://x?api_key=\"a\"SECRETMARK;password=secret\", \"status\": 401",
            Some("all"),
            "GET https://x?api_key=***\", \"status\": 401",
        ),
        (
            "Authorization: &api_key=secret1 secret2",
            Some("all"),
            "Authorization: ***",
        ),
        (
            "x-api-key: k1&api_key=secret1 status=200",
            Some("all"),
            "x-api-key: ***&api_key=*** status=200",
        ),
    ] {
        let out = core::scrub_log_text(text, rules).expect("the scrub runs");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
            out,
            "{text:?} is a fixed point"
        );
    }
    for (text, expected) in [
        (
            "{\"url\": \"https://x?api_key=tok\", \"status\": 401}",
            "{\"url\": \"https://x?api_key=***\", \"status\": 401}",
        ),
        (
            "{\"url\":\"https://x?api_key=abc;password=secret\", \"status\": 401}",
            "{\"url\":\"https://x?api_key=***\", \"status\": 401}",
        ),
    ] {
        for rules in [Some(r#"["api_key_headers"]"#), Some("all")] {
            let out = core::scrub_log_text(text, rules).expect("the scrub runs");
            assert_eq!(out, expected, "{text:?} in {rules:?}");
            assert_eq!(json(&out), json(expected), "{text:?} is valid JSON");
            assert!(!out.contains("secret"), "{text:?}");
            assert_eq!(
                core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
                out,
                "{text:?} is a fixed point"
            );
        }
    }
    let compact = "{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}";
    let compact_expected =
        "{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}";
    let compact_out = core::scrub_log_text(compact, Some("all")).expect("the scrub runs");
    assert_eq!(compact_out, compact_expected);
    assert_eq!(json(&compact_out), json(compact_expected));
    assert!(!compact_out.contains("secret"), "{compact_out:?}");
    let mut serialized = compact.to_owned();
    let mut serialized_expected = compact_expected.to_owned();
    for _ in 0..2 {
        serialized = serde_json::to_string(&serialized).expect("serialize the JSON string");
        serialized_expected =
            serde_json::to_string(&serialized_expected).expect("serialize the expected string");
    }
    let serialized_out =
        core::scrub_log_text(&serialized, Some("all")).expect("the serialized scrub runs");
    assert_eq!(serialized_out, serialized_expected);
    assert_eq!(
        core::scrub_log_text(&serialized_out, Some("all")).expect("the fixed-point scrub runs"),
        serialized_out
    );
    let compact_leak = "{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret\"}";
    let out = core::scrub_log_text(compact_leak, Some("all")).expect("the scrub runs");
    assert!(!out.contains("secret"), "{out:?}");
    assert!(out.contains("?api_key=***"), "{out:?}");
    let shell = "curl -H 'GET https://x/v1?api_key=tok_secret' https://y";
    assert_eq!(
        core::scrub_log_text(shell, Some("all")).expect("the scrub runs"),
        "curl -H 'GET https://x/v1?api_key=***' https://y"
    );
}

#[test]
fn log_correlation_tokens_and_spaced_http_status_tails_keep_clean_boundaries() {
    let jwt = "Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abcdefghij";
    let token = core::scrub_secrets(jwt, None, None).expect("the token scrub runs");
    assert_eq!(token, "Bearer~2cfeea2142b1");
    let correlation = format!("Authorization: {token} :: 401");
    for rules in [Some(r#"["auth_headers_strict"]"#), Some("all")] {
        let out = core::scrub_log_text(&correlation, rules).expect("the scrub runs");
        assert_eq!(out, correlation, "{rules:?}");
        assert_eq!(
            core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
            out,
            "{rules:?}"
        );
        let depth_one = serde_json::to_string(&json!({
            "error": format!("failed Authorization: {token} :: 599")
        }))
        .expect("serialize the bare correlation header");
        let depth_two =
            serde_json::to_string(&json!({"msg": depth_one})).expect("serialize the first wrapper");
        let serialized = serde_json::to_string(&json!({"msg": depth_two}))
            .expect("serialize the second wrapper");
        assert_eq!(
            core::scrub_log_text(&serialized, rules).expect("the serialized scrub runs"),
            serialized,
            "{rules:?}"
        );
    }
    for suffix in [
        " :: 401 Unauthorized",
        " :: 401, retrying",
        " :: 401; retrying",
        " :: 401 (Unauthorized)",
        " :: 401 \"Unauthorized\"",
        " :: 401 :: 502",
        " rejected",
        " status=401",
        " (401)",
        ", retrying",
        "; retrying",
        " :: status=401",
        "\trejected",
    ] {
        let text = format!("Authorization: {token}{suffix}");
        let out = core::scrub_log_text(&text, Some("all")).expect("the scrub runs");
        assert_eq!(out, text, "{suffix:?}");
        assert_eq!(
            core::scrub_log_text(&out, Some("all")).expect("the fixed-point scrub runs"),
            out,
            "{suffix:?}"
        );
    }
    for glued in [
        "&hunter2secret",
        ",hunter2secret",
        ";hunter2secret",
        ")hunter2secret",
    ] {
        let text = format!("Authorization: {token}{glued}");
        let expected = format!("Authorization: {token}{}***", &glued[..1]);
        assert_eq!(
            core::scrub_log_text(&text, Some("all")).expect("the scrub runs"),
            expected,
            "{text:?}"
        );
    }
    assert_eq!(
        core::scrub_log_text(&format!("Authorization: {token}&next=1"), Some("all"))
            .expect("the scrub runs"),
        format!("Authorization: {token}&next=1")
    );
    assert_eq!(
        core::scrub_log_text(
            &format!("?authorization={token}&hunter2secret"),
            Some("all")
        )
        .expect("the scrub runs"),
        format!("?authorization={token}&hunter2secret")
    );
    for (text, expected) in [
        (format!("Authorization: {token}::401"), "Authorization: ***"),
        (
            format!("Authorization: {token}secret"),
            "Authorization: ***",
        ),
        (
            format!("Authorization: {token}github~0123456789ab&hunter2secret"),
            "Authorization: ***",
        ),
        (
            format!("Authorization: {token}\\trejected"),
            "Authorization: ***",
        ),
        (
            format!("Authorization: {token} ::401"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} : 401"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} ::: 401"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: 099"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: 999"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: 401SECRET"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: 4010"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: SECRETMARK42"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: \"SECRETMARK42\""),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} : ) )SECRETMARK42"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :&&SECRETMARK42"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: 401 : ) )SECRETMARK42"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: 401)SECRETMARK42"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} :: 401\"SECRETMARK42"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} Bearer secret_token_123456"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} github~0123456789ab&hunter2secret"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            format!("Authorization: {token} ***secret"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            "Authorization: AKIA~0123456789ab aws_secret".to_owned(),
            "Authorization: AKIA~0123456789ab ***",
        ),
        (
            "Authorization: github~0123456789ab trailing".to_owned(),
            "Authorization: github~0123456789ab ***",
        ),
        (
            "Authorization: Basic~0123456789ab :: 401".to_owned(),
            "Authorization: ***",
        ),
        (
            "Authorization: Token~0123456789ab :: 401".to_owned(),
            "Authorization: ***",
        ),
        (
            format!("Authorization: {token} Cookie: sid=secret123"),
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
    ] {
        let out = core::scrub_log_text(&text, Some(r#"["auth_headers_strict"]"#))
            .expect("the scrub runs");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&out, Some(r#"["auth_headers_strict"]"#))
                .expect("the fixed-point scrub runs"),
            out,
            "{text:?}"
        );
    }
    assert_eq!(
        core::scrub_log_text(
            &format!("Authorization: {token} Cookie: sid=secret123"),
            Some("all")
        )
        .expect("the scrub runs"),
        "Authorization: Bearer~2cfeea2142b1 Cookie: ***"
    );
    for rules in [
        Some(r#"["auth_headers"]"#),
        Some(r#"["auth_headers_extended"]"#),
        Some(r#"["auth_headers_strict"]"#),
        Some("all"),
    ] {
        let literal = "Authorization: Bearer super_secret_token_987654321 :: 401";
        assert_eq!(
            core::scrub_log_text(literal, rules).expect("the scrub runs"),
            "Authorization: Bearer *** :: 401",
            "{rules:?}"
        );
        let masked = "Authorization: Bearer *** :: 401";
        assert_eq!(
            core::scrub_log_text(masked, rules).expect("the scrub runs"),
            masked,
            "{rules:?}"
        );
    }
    for text in [
        "Authorization: Bearer tok : SECRETMARK42",
        "Authorization: Bearer tok :: SECRETMARK42",
    ] {
        for rules in [Some(r#"["auth_headers"]"#), Some("all")] {
            assert_eq!(
                core::scrub_log_text(text, rules).expect("the scrub runs"),
                "Authorization: Bearer ***",
                "{text:?} in {rules:?}"
            );
        }
    }
    assert_eq!(
        core::scrub_log_text(
            "Authorization: Bearer access_token : secret123",
            Some(r#"["auth_headers"]"#)
        )
        .expect("the scrub runs"),
        "Authorization: Bearer ***"
    );
    assert_eq!(
        core::scrub_log_text(
            "Authorization: Bearer access_token : secret123",
            Some("all")
        )
        .expect("the scrub runs"),
        "Authorization: Bearer access_token : ***"
    );
    let quoted = format!("{{\"Authorization\": \"{token} :: 401\"}}");
    let quoted_out = core::scrub_log_text(&quoted, Some("all")).expect("the scrub runs");
    assert_eq!(quoted_out, "{\"Authorization\": \"***\"}");
    assert_eq!(json(&quoted_out), json("{\"Authorization\": \"***\"}"));
    let wrapped = format!("curl -H 'Authorization: {token} :: 401' https://x");
    assert_eq!(
        core::scrub_log_text(&wrapped, Some("all")).expect("the scrub runs"),
        "curl -H 'Authorization: ***' https://x"
    );
    for (text, rules, expected) in [
        (
            "Authorization: Bearer~2cfeea2142b1 :: 401",
            Some(r#"["auth_headers_strict"]"#),
            "Authorization: Bearer~2cfeea2142b1 :: 401",
        ),
        (
            "bearer~2cfeea2142b1 :: 401",
            Some(r#"["auth_headers_strict"]"#),
            "bearer~2cfeea2142b1 :: 401",
        ),
        (
            "BEARER~2cfeea2142b1 :: 401",
            Some("all"),
            "BEARER~2cfeea2142b1 :: 401",
        ),
        (
            "Proxy-Authorization: Bearer~2cfeea2142b1 :: 401",
            Some("all"),
            "Proxy-Authorization: Bearer~2cfeea2142b1 :: 401",
        ),
        (
            "proxy_authorization=Bearer~2cfeea2142b1 :: 401",
            Some("all"),
            "proxy_authorization=Bearer~2cfeea2142b1 :: 401",
        ),
        (
            "Authorization: Bearer : ) )SECRETMARK42",
            Some("all"),
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer :&&SECRETMARK42",
            Some("all"),
            "Authorization: Bearer ***",
        ),
        (
            "Authorization: Bearer : ]SECRETMARK42",
            Some("all"),
            "Authorization: Bearer ***",
        ),
        (
            "x-api-key: : ) )SECRETMARK42",
            Some(r#"["api_key_headers"]"#),
            "x-api-key: ***",
        ),
    ] {
        let out = core::scrub_log_text(text, rules).expect("the scrub runs");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
            out,
            "{text:?}"
        );
    }
}

#[test]
fn log_scrub_masks_leading_escaped_whitespace_and_status_tail_credentials() {
    // Leading literal escaped whitespace belongs outside an owner/auth mask,
    // while standalone conninfo still masks the whole token. Nested and quoted
    // credentials after whitespace or status tails fail closed, preserving only
    // clean redacted-scheme diagnostics.
    let rows: &[(&str, &str, &str)] = &[
        (
            r#"["api_key_headers"]"#,
            r"GET https://x/v1?api_key=\tSECRETMARK42 rejected",
            r"GET https://x/v1?api_key=\t*** rejected",
        ),
        (
            "all",
            r"GET https://x/v1?api_key=\tSECRETMARK42 rejected",
            r"GET https://x/v1?api_key=\t*** rejected",
        ),
        (
            "default",
            r"GET https://x/v1?api_key=\tSECRETMARK42 rejected",
            "GET https://x/v1?api_key=*** rejected",
        ),
        (
            r#"["api_key_headers","uri_query_creds_extended"]"#,
            r"GET https://x/v1?api_key=\t,",
            "GET https://x/v1?api_key=***",
        ),
        (
            r#"["api_key_headers","uri_query_creds_extended"]"#,
            "?api_key=,",
            "?api_key=,",
        ),
        (
            r#"["auth_headers_strict"]"#,
            r"GET https://x/v1?authorization=\tBearer SECRETMARK42 rejected",
            r"GET https://x/v1?authorization=\tBearer *** rejected",
        ),
        (
            r#"["auth_headers"]"#,
            r"GET https://x/v1?authorization=\tBearer SECRETMARK42 rejected",
            r"GET https://x/v1?authorization=\tBearer *** rejected",
        ),
        (
            "all",
            "Authorization: Bearer abcdef123456 ApiKey SECRETMARK42",
            "Authorization: Bearer ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Bearer abcdef123456 :: 401 ApiKey SECRETMARK42",
            "Authorization: Bearer ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Bearer~2cfeea2142b1 prose Token SECRETMARK42",
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "GET https://x?authorization=Bearer abcdef123456 prose Bearer SECRETMARK42",
            "GET https://x?authorization=Bearer ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Bearer abcdef123456 :: 401 \"ApiKey SECRETMARK42\"",
            "Authorization: Bearer ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Bearer~2cfeea2142b1 :: 401, \"ApiKey SECRETMARK42\"",
            "Authorization: Bearer~2cfeea2142b1 ***",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: Bearer abcdef123456 :: 401 \"Bearer ***\"",
            "Authorization: Bearer *** :: 401 \"Bearer ***\"",
        ),
        (
            "all",
            r#"{"url": "https://x?password=secret", "token": "SECRETMARK42"}"#,
            r#"{"url": "https://x?password=***"}"#,
        ),
        (
            "all",
            r#"{"url":"https://x?password=secret" , "token":"SECRETMARK42"}"#,
            r#"{"url":"https://x?password=***"}"#,
        ),
        (
            "all",
            r#"{"url":"https://x?password=secret", "next":"SECRETMARK42"#,
            r#"{"url":"https://x?password=***"#,
        ),
        (
            "all",
            r#"{"request":{"url":"https://x?password=secret","method":"POST"},"status":200}"#,
            r#"{"request":{"url":"https://x?password=***","method":"POST"},"status":200}"#,
        ),
        (
            "all",
            r#"{"request":{"url":"https://x?password=secret","method":""},"status":200}"#,
            r#"{"request":{"url":"https://x?password=***","method":""},"status":200}"#,
        ),
        (
            "all",
            r#"{"url": "https://x?password=secret", "next":"safe"}"#,
            r#"{"url": "https://x?password=***", "next":"safe"}"#,
        ),
        (
            r#"["auth_headers"]"#,
            "Authorization: opaque_tok :: 401",
            "Authorization: opaque_tok :: 401",
        ),
        (
            r#"["auth_headers_extended"]"#,
            "Authorization: opaque_tok_with_digit_123456 :: 401",
            "Authorization: *** :: 401",
        ),
        (
            r#"["auth_headers_strict"]"#,
            "Authorization: opaque_tok :: 401",
            "Authorization: ***",
        ),
    ];
    for &(rules, text, expected) in rows {
        let out = core::scrub_log_text(text, Some(rules)).expect("the scrub runs");
        assert_eq!(out, expected, "{text:?} under {rules}");
        assert!(
            !out.contains("SECRETMARK42"),
            "the planted credential survived: {text:?} under {rules}"
        );
        assert_eq!(
            core::scrub_log_text(&out, Some(rules)).expect("the fixed-point scrub runs"),
            out,
            "{text:?} under {rules} is not a fixed point"
        );
        if expected.ends_with('}') {
            let _: Value = serde_json::from_str(&out)
                .unwrap_or_else(|error| panic!("{text:?} masked to invalid JSON: {error}"));
        }
    }

    let supported_bs = "\\".repeat(7);
    let supported = format!(
        "{{\"outer\":\"{{{{{supported_bs}\"u{supported_bs}\":{supported_bs}\"?password=secret{supported_bs}\"}}}}\"}}"
    );
    let supported_expected = supported.replace("password=secret", "password=***");
    let rules = Some(r#"["uri_query_creds_extended"]"#);
    assert_eq!(
        core::scrub_log_text(&supported, rules).expect("the supported arity scrub runs"),
        supported_expected
    );

    let over_cap_bs = "\\".repeat(9);
    let over_cap_bare = format!(
        "\"{{{{{over_cap_bs}\"u{over_cap_bs}\":{over_cap_bs}\"?password=secret{over_cap_bs}\"}}}}\""
    );
    let over_cap_bare_expected =
        format!("\"{{{{{over_cap_bs}\"u{over_cap_bs}\":{over_cap_bs}\"?password=***");
    assert_eq!(
        core::scrub_log_text(&over_cap_bare, rules).expect("the over-cap bare scrub runs"),
        over_cap_bare_expected
    );

    let over_cap_wrapped = format!(
        "{{\"outer\":\"{{{{{over_cap_bs}\"u{over_cap_bs}\":{over_cap_bs}\"?password=secret{over_cap_bs}\"}}}}\"}}"
    );
    let over_cap_wrapped_expected = format!(
        "{{\"outer\":\"{{{{{over_cap_bs}\"u{over_cap_bs}\":{over_cap_bs}\"?password=***\"}}"
    );
    let out = core::scrub_log_text(&over_cap_wrapped, rules).expect("the over-cap scrub runs");
    assert_eq!(out, over_cap_wrapped_expected);
    let _: Value = serde_json::from_str(&out).expect("the over-cap wrapped output stays JSON");
    assert_eq!(
        core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
        out
    );
}

// --- fold / unfold ------------------------------------------------------

#[test]
fn a_non_identity_fold_carries_utf16_length_and_origins() {
    let original = "🔐\u{200B}AKIAIOSFODNN7EXAMPLE";
    let folded = json(
        &core::fold_with_offsets_json(
            original,
            Some("minimal"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid mode"),
    );
    let folded_text = folded["text"].as_str().expect("the folded text");
    assert_eq!(folded_text, "🔐AKIAIOSFODNN7EXAMPLE");
    assert_eq!(folded["utf16_length"], 22);
    // 🔐 is astral: both of its folded units start the source scalar at 0 and
    // end it at 2; the key starts at source unit 3 (the dropped space is 2).
    let mut expected = vec![0, 0];
    expected.extend(3..=22);
    assert_eq!(folded["origins"], serde_json::json!(expected));
    let mut expected_ends = vec![2, 2];
    expected_ends.extend(4..=23);
    assert_eq!(folded["origin_ends"], serde_json::json!(expected_ends));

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
    let identity_raw = core::fold_with_offsets_json(
        identity_input,
        Some("minimal"),
        None,
        None,
        false,
        false,
        false,
        &[],
    )
    .expect("a valid mode");
    let identity = json(&identity_raw);
    assert_eq!(identity["text"], identity_input);
    assert_eq!(identity["utf16_length"], 8);
    assert_eq!(identity["origins"], Value::Null);
    assert_eq!(identity["origin_ends"], Value::Null);

    // Identity coordinates pass through, astral code units included.
    let mapped = json(
        &core::unfold_spans_json(&identity_raw, r#"[[0, 2],{"start":2,"end":8}]"#)
            .expect("in-bounds identity spans"),
    );
    assert_eq!(mapped, serde_json::json!([[0, 2], {"start": 2, "end": 8}]));
    assert_eq!(js_slice(identity_input, 0, 2), "🔐");

    let non_identity_raw = core::fold_with_offsets_json(
        "🔐\u{200B}secret",
        Some("minimal"),
        None,
        None,
        false,
        false,
        false,
        &[],
    )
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
fn a_fold_span_covers_the_whole_source_scalar_it_touches() {
    let original = "x\u{200B}🔐y";
    let folded = json(
        &core::fold_with_offsets_json(
            original,
            Some("minimal"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(folded["text"], "x🔐y");
    // 🔐 is astral, so both of its folded code units name the source scalar's
    // whole 2..4 range instead of a synthesized position inside it.
    assert_eq!(folded["origins"], serde_json::json!([0, 2, 2, 4]));
    assert_eq!(folded["origin_ends"], serde_json::json!([1, 4, 4, 5]));

    // Spans between the folded astral scalar's surrogate halves unfold to the
    // whole source scalar: a mapped span never slices a lone surrogate.
    let mapped = json(
        &core::unfold_spans_json(&folded.to_string(), r#"[[1,2],[2,3],[1,3]]"#)
            .expect("JavaScript permits spans between surrogate halves"),
    );
    assert_eq!(mapped, serde_json::json!([[2, 4], [2, 4], [2, 4]]));
    assert_eq!(js_slice(original, 2, 4), "🔐");
}

#[test]
fn identity_fold_widens_split_astral_spans_to_scalar_boundaries() {
    let source = "a😀b🔐";
    let folded_raw = core::fold_with_offsets_json(
        source,
        Some("minimal"),
        None,
        None,
        false,
        false,
        false,
        &[],
    )
    .expect("a valid identity fold");
    let folded = json(&folded_raw);
    assert_eq!(folded["origins"], Value::Null);
    assert_eq!(folded["utf16_length"], 6);

    let mapped = json(
        &core::unfold_spans_json(
            &folded_raw,
            r#"[[1,2],[2,3],[0,2],[2,4],[2,5],{"tag":"mid","start":4,"end":5}]"#,
        )
        .expect("in-bounds identity spans"),
    );
    assert_eq!(
        mapped,
        serde_json::json!([
            [1, 3],
            [1, 3],
            [0, 3],
            [1, 4],
            [1, 6],
            {"tag": "mid", "start": 4, "end": 6}
        ])
    );
    assert_eq!(js_slice(source, 1, 3), "😀");
    assert_eq!(js_slice(source, 4, 6), "🔐");
}

#[test]
fn nfkc_folds_unfold_to_exact_source_utf16_bounds() {
    // NFKC re-shapes scalars in both directions: a 2-unit astral scalar can
    // fold to one BMP unit, and a 1-unit scalar can expand to several. The
    // folded span must still slice exactly the source scalar the match came
    // from — never a lone surrogate.
    let cases: &[(&str, &str, &str)] = &[
        // astral mathematical bold A -> ASCII A
        ("𝐀", "nfkc_invisible", "A"),
        ("x\u{200B}𝐀", "nfkc_invisible", "xA"),
        // ligatures and fullwidth ASCII expand
        ("ﬁ", "nfkc_invisible", "fi"),
        ("ｓｋ－", "nfkc_invisible", "sk-"),
        // compatibility lookalikes
        ("\u{212A}\u{017F}", "nfkc_invisible", "Ks"),
        // the Turkish I outliers need the renderless rule set
        ("admİn", "nfkc_renderless", "admin"),
        ("admın", "nfkc_renderless", "admin"),
        // renderless drops the Hangul filler and braille blank entirely,
        // nfkc_default_ignorable drops the DI Hangul filler while keeping
        // the non-DI braille blank, and nfkc_invisible keeps both (NFKC
        // rewrites U+3164 to U+1160).
        (
            "sk\u{3164}abc\u{2800}12345",
            "nfkc_renderless",
            "skabc12345",
        ),
        (
            "sk\u{3164}abc\u{2800}12345",
            "nfkc_default_ignorable",
            "skabc\u{2800}12345",
        ),
        (
            "4111\u{2063}1111\n\u{FF21}",
            "nfkc_default_ignorable",
            "41111111\nA",
        ),
        (
            "sk\u{3164}abc\u{2800}12345",
            "nfkc_invisible",
            "sk\u{1160}abc\u{2800}12345",
        ),
    ];
    for &(source, mode, expected) in cases {
        let folded = json(
            &core::fold_with_offsets_json(source, Some(mode), None, None, false, false, false, &[])
                .unwrap_or_else(|error| panic!("{source:?} in {mode}: {}", error.to_json())),
        );
        assert_eq!(folded["text"], expected, "{source:?} in {mode}");
        let length: usize = folded["utf16_length"]
            .as_u64()
            .expect("a length")
            .try_into()
            .expect("a usize");
        let mapped = json(
            &core::unfold_spans_json(&folded.to_string(), &format!("[[0, {length}]]"))
                .expect("the whole-folded-text span"),
        );
        let start = mapped[0][0].as_u64().expect("a start") as usize;
        let end = mapped[0][1].as_u64().expect("an end") as usize;
        assert_eq!(
            js_slice(source, start, end),
            source,
            "the whole-span unfold of {source:?} in {mode} must cover exactly the source"
        );
    }

    // The astral-to-BMP case carries the end map; without it the span would end
    // at the lone high surrogate, so this pins the wire shape too.
    let astral = json(
        &core::fold_with_offsets_json(
            "𝐀",
            Some("nfkc_invisible"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(astral["origins"], serde_json::json!([0]));
    assert_eq!(astral["origin_ends"], serde_json::json!([2]));
    let mapped = json(
        &core::unfold_spans_json(&astral.to_string(), r#"[[0,1]]"#)
            .expect("the folded scalar's own unit"),
    );
    assert_eq!(mapped, serde_json::json!([[0, 2]]));
    assert_eq!(js_slice("𝐀", 0, 2), "𝐀");

    // A BMP-only fold's map stays lean: `origins[k] + 1` is already the end.
    let bmp = json(
        &core::fold_with_offsets_json(
            "ﬁ",
            Some("nfkc_invisible"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(bmp["origins"], serde_json::json!([0, 0]));
    assert_eq!(
        bmp["origin_ends"],
        Value::Null,
        "one-code-unit source scalars need no end map"
    );
    let mapped = json(
        &core::unfold_spans_json(&bmp.to_string(), r#"[[0,1],[1,2]]"#)
            .expect("half-expansion spans"),
    );
    assert_eq!(mapped, serde_json::json!([[0, 1], [0, 1]]));
}

#[test]
fn nfkc_folds_keep_multiline_mostly_ascii_text_intact() {
    // The per-scalar ASCII path inside `fold_pipeline`: a single `\n` (or any
    // non-ASCII scalar) defeats the whole-text fast path, so every surviving
    // ASCII scalar must still fold to itself with exact offsets.
    let source = "first line\nsecond ｓｋ－ﬁ line\tend";
    let folded = json(
        &core::fold_with_offsets_json(
            source,
            Some("nfkc_invisible"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(folded["text"], "first line\nsecond sk-fi line\tend");
    let mapped = json(
        &core::unfold_spans_json(&folded.to_string(), r#"[[18, 23]]"#)
            .expect("the folded word's span"),
    );
    assert_eq!(
        js_slice(
            source,
            mapped[0][0].as_u64().expect("a start") as usize,
            mapped[0][1].as_u64().expect("an end") as usize
        ),
        "ｓｋ－ﬁ"
    );

    // `ascii_printable` keeps only 0x20..=0x7E: it drops the newline, tab and
    // the non-ASCII word rather than folding it. The per-char path only changes
    // cost, never the table modes' answer.
    assert_eq!(
        json(
            &core::fold_with_offsets_json(
                source,
                Some("ascii_printable"),
                None,
                None,
                false,
                false,
                false,
                &[]
            )
            .expect("a valid fold")
        )["text"],
        "first linesecond  lineend"
    );
}

#[test]
fn fold_fullstop_defaults_per_mode_and_is_refused_where_it_cannot_apply() {
    // All three NFKC modes fold the ideographic full stop by default.
    for mode in [
        "nfkc_invisible",
        "nfkc_default_ignorable",
        "nfkc_renderless",
    ] {
        let defaulted = json(
            &core::fold_with_offsets_json(
                "end\u{3002}",
                Some(mode),
                None,
                None,
                false,
                false,
                false,
                &[],
            )
            .expect("the mode's default"),
        );
        assert_eq!(
            defaulted["text"], "end.",
            "{mode} folds the ideographic full stop by default"
        );
        assert_eq!(
            json(
                &core::fold_with_offsets_json(
                    "end\u{3002}",
                    Some(mode),
                    Some(true),
                    None,
                    false,
                    false,
                    false,
                    &[]
                )
                .expect("an explicit opt-in")
            ),
            defaulted,
            "{mode} accepts an explicit true"
        );
        assert_eq!(
            json(
                &core::fold_with_offsets_json(
                    "end\u{3002}",
                    Some(mode),
                    Some(false),
                    None,
                    false,
                    false,
                    false,
                    &[]
                )
                .expect("an explicit opt-out")
            )["text"],
            "end\u{3002}",
            "{mode} leaves the ideographic full stop when told to"
        );
    }
    // A table mode never folds it, and asking for that fold is refused rather
    // than silently ignored.
    for fold_fullstop in [None, Some(false)] {
        assert_eq!(
            json(
                &core::fold_with_offsets_json(
                    "end\u{3002}",
                    Some("minimal"),
                    fold_fullstop,
                    None,
                    false,
                    false,
                    false,
                    &[],
                )
                .expect("the table default or an explicit false")
            )["text"],
            "end\u{3002}"
        );
    }
    for mode in [
        "minimal",
        "renderless",
        "default_ignorable",
        "ascii_printable",
    ] {
        assert_err(
            core::fold_with_offsets_json(
                "end",
                Some(mode),
                Some(true),
                None,
                false,
                false,
                false,
                &[],
            ),
            ErrorCode::InvalidArgument,
        );
    }
}

#[test]
fn fold_option_validation_agrees_with_the_fold_that_follows_it() {
    // The scan-free check the TypeScript boundary runs when it refuses an
    // oversized input before copying it: it must report exactly the option
    // refusal the fold itself would, so an incoherent option never hides
    // behind the input limit.
    let cases = [
        (None, None),
        (Some("nfkc_invisible"), None),
        (Some("nfkc_invisible"), Some(true)),
        (Some("ascii_printable"), None),
        (Some("minimal"), Some(true)),
        (Some("nope"), None),
        (Some("nope"), Some(true)),
    ];
    for (mode, fold_fullstop) in cases {
        let checked = core::validate_fold_options(mode, fold_fullstop)
            .err()
            .map(|error| error.code());
        let folded = core::fold_with_offsets_json(
            "text",
            mode,
            fold_fullstop,
            None,
            false,
            false,
            false,
            &[],
        )
        .err()
        .map(|error| error.code());
        assert_eq!(checked, folded, "{mode:?} with {fold_fullstop:?}");
    }
}

#[test]
fn unfold_rejects_malformed_and_inconsistent_documents() {
    let folded = core::fold_with_offsets_json(
        "a\u{200B}b",
        Some("minimal"),
        None,
        None,
        false,
        false,
        false,
        &[],
    )
    .expect("a valid mode");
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

    // The end map is validated where it is present: it must match the length,
    // stay ordered, and end after its origin.
    for bad_ends in [
        serde_json::json!([1]),
        serde_json::json!([2, 0]),
        serde_json::json!([0, 3]),
    ] {
        let mut tampered = good.clone();
        tampered["origin_ends"] = bad_ends;
        assert_err(
            core::unfold_spans_json(&tampered.to_string(), "[[0,1]]"),
            ErrorCode::InvalidArgument,
        );
    }
    let mut tampered = good.clone();
    tampered["origins"] = Value::Null;
    tampered["origin_ends"] = serde_json::json!([1, 3]);
    assert_err(
        core::unfold_spans_json(&tampered.to_string(), "[[0,1]]"),
        ErrorCode::InvalidArgument,
    );
    // A hand-built BMP map without the end map still unfolds: `origin + 1` is
    // the exact source end when every kept scalar is one code unit.
    let mut hand_built = good.clone();
    hand_built["origin_ends"] = Value::Null;
    assert_eq!(
        json(
            &core::unfold_spans_json(&hand_built.to_string(), "[[0,2]]")
                .expect("a BMP coordinate map")
        ),
        serde_json::json!([[0, 3]])
    );
}

#[test]
fn fold_modes_are_the_closed_set() {
    assert_eq!(
        json(
            &core::fold_with_offsets_json("a🔐b\tc", None, None, None, false, false, false, &[])
                .expect("the default mode")
        )["text"],
        "abc"
    );
    let modes = [
        "nfkc_invisible",
        "nfkc_default_ignorable",
        "nfkc_renderless",
        "minimal",
        "default_ignorable",
        "renderless",
        "ascii_printable",
        "compact_alnum",
    ];
    assert_eq!(modes.len(), tors::fold_impl::FOLD_MODE_NAMES.len());
    for mode in modes {
        core::fold_with_offsets_json(
            "a\u{200B}b",
            Some(mode),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .unwrap_or_else(|error| panic!("{mode}: {}", error.to_json()));
    }
    for mode in ["fold", "MINIMAL", "NFKC_invisible"] {
        assert_err(
            core::fold_with_offsets_json("x", Some(mode), None, None, false, false, false, &[]),
            ErrorCode::InvalidMode,
        );
    }
}

#[test]
fn a_valid_cap_is_enforced_as_a_character_limit() {
    let text = "a\u{200B}b";
    let folded = json(
        &core::fold_with_offsets_json(
            text,
            Some("minimal"),
            None,
            Some(2),
            false,
            false,
            false,
            &[],
        )
        .expect("at the cap"),
    );
    assert_eq!(folded["text"], "ab");
    assert_eq!(folded["utf16_length"], 2);
    assert_err(
        core::fold_with_offsets_json(
            text,
            Some("minimal"),
            None,
            Some(1),
            false,
            false,
            false,
            &[],
        ),
        ErrorCode::CharLimitExceeded,
    );
    // The cap counts folded scalars: an astral scalar is 1 char (2 UTF-16 code units).
    let astral = json(
        &core::fold_with_offsets_json(
            "🔐",
            Some("minimal"),
            None,
            Some(1),
            false,
            false,
            false,
            &[],
        )
        .expect("one scalar"),
    );
    assert_eq!(astral["text"], "🔐");
    assert_eq!(astral["utf16_length"], 2);
    assert_err(
        core::fold_with_offsets_json(
            "🔐a",
            Some("minimal"),
            None,
            Some(1),
            false,
            false,
            false,
            &[],
        ),
        ErrorCode::CharLimitExceeded,
    );
    // NFKC expansion is bounded the same way: U+FDFA folds to 18 scalars.
    assert_err(
        core::fold_with_offsets_json(
            "\u{FDFA}",
            Some("nfkc_invisible"),
            None,
            Some(17),
            false,
            false,
            false,
            &[],
        ),
        ErrorCode::CharLimitExceeded,
    );
    assert_eq!(
        json(
            &core::fold_with_offsets_json(
                "\u{FDFA}",
                Some("nfkc_renderless"),
                None,
                Some(18),
                false,
                false,
                false,
                &[],
            )
            .expect("exactly at the cap")
        )["utf16_length"],
        18
    );
}

#[test]
fn fold_stages_and_collapsed_runs_ride_the_wire() {
    // `compact_alnum` keeps letters and digits; the origin map still points at
    // each kept source scalar.
    let compact = json(
        &core::fold_with_offsets_json(
            "a-b",
            Some("compact_alnum"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(compact["text"], "ab");
    assert_eq!(compact["origins"], json!([0, 2]));
    assert_eq!(compact["origin_ends"], Value::Null);

    // Typographic folding and full case folding compose.
    let canonical = json(
        &core::fold_with_offsets_json(
            "Straße‐1234",
            Some("minimal"),
            None,
            None,
            true,
            false,
            true,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(canonical["text"], "strasse-1234");

    // A collapsed whitespace run reports its whole source range through
    // `origin_ends`, and `unfold_spans` maps the retained space onto it.
    let raw =
        core::fold_with_offsets_json("a  b", Some("minimal"), None, None, false, true, false, &[])
            .expect("a valid fold");
    let collapsed = json(&raw);
    assert_eq!(collapsed["text"], "a b");
    assert_eq!(collapsed["origins"], json!([0, 1, 3]));
    assert_eq!(collapsed["origin_ends"], json!([1, 3, 4]));
    assert_eq!(
        json(&core::unfold_spans_json(&raw, "[[1, 2]]").expect("unfold")),
        json!([[1, 3]])
    );

    // An option the mode cannot carry is a caller-side argument error.
    assert_err(
        core::fold_with_offsets_json(
            "a",
            Some("compact_alnum"),
            None,
            None,
            false,
            true,
            false,
            &[],
        ),
        ErrorCode::InvalidArgument,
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
            None,
            valid_limit(core::validate_max_chars(Some(2.0))),
            false,
            false,
            false,
            &[],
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
        core::strip_invisible("a\u{200B}b\u{2800}c", None, &[]).expect("the default mode"),
        "abc"
    );
    assert_eq!(
        core::strip_invisible("a\u{200B}b", Some("minimal"), &[]).expect("the minimal mode"),
        "ab"
    );
    assert_eq!(
        core::strip_invisible("a\u{2800}b", Some("minimal"), &[]).expect("the minimal mode"),
        "a\u{2800}b",
        "the braille blank is renderless but not default-ignorable"
    );
    for mode in ["nfkc_invisible", "nfkc_default_ignorable", "nope"] {
        assert_err(
            core::strip_invisible("x", Some(mode), &[]),
            ErrorCode::InvalidMode,
        );
    }
}

#[test]
fn has_visible_ink_answers_for_blank_and_inked_text() {
    assert!(!core::has_visible_ink("", &[]));
    assert!(!core::has_visible_ink(" \t\n\u{200B}\u{2800}", &[]));
    assert!(core::has_visible_ink("x", &[]));
    assert!(core::has_visible_ink("\u{200B}🔐", &[]));
}

// --- strip_controls -------------------------------------------------------

/// The default policy at the [core](core::strip_controls) seam: no ANSI
/// parsing, one space per scrubbed run.
fn strip_controls(text: &str, mode: Option<&str>, mask: &[usize]) -> Result<String, CoreError> {
    core::strip_controls(text, mode, false, None, mask)
}

#[test]
fn strip_controls_defaults_to_c0_and_takes_the_explicit_name() {
    let text = "a\u{0000}\u{001f}\u{7f}b";
    assert_eq!(
        strip_controls(text, None, &[]).expect("the default mode"),
        "a b"
    );
    assert_eq!(
        strip_controls(text, Some("c0"), &[]).expect("the explicit default"),
        strip_controls(text, None, &[]).expect("the absent spelling"),
        "the explicit `c0` name is the absent spelling's mode",
    );
    // C1 is the documented scope cut of the default mode: it passes through.
    assert_eq!(
        strip_controls("a\u{0085}b", None, &[]).expect("the default mode"),
        "a\u{0085}b",
    );
    // A string with nothing to scrub is the identity value at the seam.
    assert_eq!(
        strip_controls("plain café 🔐", None, &[]).expect("the default mode"),
        "plain café 🔐",
    );
}

#[test]
fn strip_controls_nonprintable_scrubs_every_non_printable_class() {
    // C0, DEL, C1 endpoints, Zl/Zp, Cf bidi/ZWSP, non-ASCII Zs, in one mixed run:
    // one space, and adjacent runs stay separate across clean text.
    assert_eq!(
        strip_controls(
            "a\x00\x7f\u{0080}\u{009f}\u{2028}\u{2029}\u{202e}\u{00a0}b",
            Some("nonprintable"),
            &[],
        )
        .expect("the maximal mode"),
        "a b",
    );
    assert_eq!(
        strip_controls("a\u{200b}b\u{3000}c", Some("nonprintable"), &[]).expect("the maximal mode"),
        "a b c",
    );
    // Printable text, including astral scalars, is the identity.
    assert_eq!(
        strip_controls("plain café 🔐 text", Some("nonprintable"), &[]).expect("the maximal mode"),
        "plain café 🔐 text",
    );
}

#[test]
fn strip_controls_removes_ansi_sequences_and_takes_the_deletion_policy() {
    assert_eq!(
        core::strip_controls("render\x1b[31mred\x1b[0m!", Some("c0"), true, None, &[])
            .expect("valid options"),
        "renderred!"
    );
    assert_eq!(
        core::strip_controls("a\u{009b}31mb", None, true, None, &[]).expect("valid options"),
        "ab"
    );
    // The control run around a deleted sequence stays one run.
    assert_eq!(
        core::strip_controls("\u{0000}\x1b[31m\u{0000}", None, true, None, &[])
            .expect("valid options"),
        " "
    );
    assert_eq!(
        core::strip_controls("a\x00b\x00c", None, false, Some(""), &[]).expect("valid options"),
        "abc"
    );
    // A masked position keeps its mode classification through ANSI parsing.
    assert_eq!(
        core::strip_controls("a\u{FFFD}\x1b[31mb", Some("nonprintable"), true, None, &[1])
            .expect("valid options"),
        "a b"
    );
}

#[test]
fn strip_controls_refuses_an_invalid_replacement_naming_the_documented_set() {
    let error = core::strip_controls("x", None, false, Some("  "), &[])
        .expect_err("a multi-space replacement is not part of the closed policy");
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert!(error.message().contains("' '"), "{}", error.message());
    assert!(error.message().contains("''"), "{}", error.message());
}

#[test]
fn strip_controls_refuses_unknown_modes_naming_the_documented_set() {
    let error = strip_controls("x", Some("nonprintable "), &[]).expect_err("a trailing space");
    assert_eq!(error.code(), ErrorCode::InvalidMode);
    assert!(error.message().contains("'c0'"), "{}", error.message());
    assert!(
        error.message().contains("'nonprintable'"),
        "{}",
        error.message()
    );
    assert_err(strip_controls("x", Some(""), &[]), ErrorCode::InvalidMode);
}

// --- lone surrogates ------------------------------------------------------

// The boundary that took the text in neutralized each lone surrogate to one
// `U+FFFD` (the JavaScript layer passes the positions, the pyo3 layer the Python
// ones), so these tests stand in for that boundary: the text holds the printable
// replacement and the mask holds the scalar index the surrogate occupied.

#[test]
fn a_masked_position_is_non_printable_in_every_printability_surface() {
    // `a` + one neutralized lone surrogate + `b`: the surrogate was scalar 1.
    let text = "a\u{FFFD}b";
    let mask = [1usize];
    assert!(!core::has_visible_ink("\u{FFFD}", &[0]));
    assert!(
        core::has_visible_ink("\u{FFFD}", &[]),
        "unmasked, it is printable"
    );
    assert!(!core::has_visible_ink(" \t\u{FFFD}\n", &[2]));

    assert_eq!(
        core::strip_invisible(text, None, &mask).expect("the default mode"),
        "ab"
    );
    assert_eq!(
        core::strip_invisible(text, Some("minimal"), &mask).expect("the minimal mode"),
        text,
        "minimal and default_ignorable keep the replacement"
    );

    assert_eq!(
        strip_controls(text, Some("nonprintable"), &mask).expect("the maximal mode"),
        "a b"
    );
    assert_eq!(
        strip_controls(text, None, &mask).expect("the c0 default"),
        text,
        "a surrogate is not a C0 control"
    );

    let folded = json(
        &core::fold_with_offsets_json(
            text,
            Some("renderless"),
            None,
            None,
            false,
            false,
            false,
            &mask,
        )
        .expect("a valid fold"),
    );
    assert_eq!(folded["text"], "ab");
    assert_eq!(folded["origins"], json!([0, 2]));
    assert_eq!(folded["utf16_length"], 2);

    let kept = json(
        &core::fold_with_offsets_json(
            text,
            Some("minimal"),
            None,
            None,
            false,
            false,
            false,
            &mask,
        )
        .expect("a valid fold"),
    );
    assert_eq!(kept["text"], text);
    assert_eq!(kept["origins"], Value::Null, "the identity fold has no map");
}

#[test]
fn a_mask_index_counts_scalars_not_utf16_code_units() {
    // `🔐` is one scalar in two UTF-16 code units, so the neutralized surrogate that
    // follows it is mask entry 1, not entry 2: an off-by-one here would classify the
    // astral scalar as the surrogate and leave the `U+FFFD` printable.
    let text = "🔐\u{FFFD}b";
    let raw = core::fold_with_offsets_json(
        text,
        Some("renderless"),
        None,
        None,
        false,
        false,
        false,
        &[1],
    )
    .expect("a valid fold");
    let folded = json(&raw);
    assert_eq!(folded["text"], "🔐b");
    assert_eq!(folded["utf16_length"], 3);
    // Both folded emoji units map onto the astral scalar's own range, and `b` maps
    // onto its code unit after it: never a fragment, never a lone surrogate.
    assert_eq!(folded["origins"], json!([0, 0, 3]));
    assert_eq!(folded["origin_ends"], json!([2, 2, 4]));

    let mapped =
        json(&core::unfold_spans_json(&raw, "[[0, 3]]").expect("the whole folded text is a span"));
    assert_eq!(
        mapped,
        json!([[0, 4]]),
        "the source's four UTF-16 code units"
    );
    assert_eq!(
        js_slice("🔐\u{FFFD}b", 3, 4),
        "b",
        "the kept scalar after the astral scalar is still sliceable"
    );
}

#[test]
fn an_empty_mask_leaves_a_literal_replacement_printable_under_table_modes() {
    // The mask is positional, so the same scalar is ink without it: a literal
    // `U+FFFD` in the caller's own text is printable under `has_visible_ink`,
    // `strip_invisible`, `strip_controls`, and table-only `renderless`.
    let literal = "a\u{FFFD}b";
    assert!(core::has_visible_ink("\u{FFFD}", &[]));
    assert_eq!(
        core::strip_invisible(literal, Some("renderless"), &[]).expect("the default mode"),
        literal
    );
    assert_eq!(
        strip_controls(literal, Some("nonprintable"), &[]).expect("the maximal mode"),
        literal
    );
    let folded = json(
        &core::fold_with_offsets_json(
            literal,
            Some("renderless"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(folded["text"], literal);
}

#[test]
fn nfkc_default_ignorable_preserves_whitespace_and_tracks_astral_utf16_origins() {
    // Astral kept scalar + BMP dropped DI + fullwidth letter.
    let kept_astral = "🔐\u{2063}\u{FF21}";
    let raw = core::fold_with_offsets_json(
        kept_astral,
        Some("nfkc_default_ignorable"),
        None,
        None,
        false,
        false,
        false,
        &[],
    )
    .expect("a valid fold");
    let folded = json(&raw);
    assert_eq!(folded["text"], "🔐A");
    assert_eq!(folded["utf16_length"], 3);
    assert_eq!(folded["origins"], json!([0, 0, 3]));
    assert_eq!(folded["origin_ends"], json!([2, 2, 4]));
    assert_eq!(
        json(&core::unfold_spans_json(&raw, "[[0, 2], [2, 3]]").expect("unfold")),
        json!([[0, 2], [3, 4]])
    );

    // Astral dropped Unicode tag + fullwidth letter: every kept scalar is 1
    // UTF-16 code unit, so origin_ends stays null while origins skips the
    // 2-unit astral tag.
    let dropped_astral = "x\u{E0041}\u{FF21}";
    let raw_tag = core::fold_with_offsets_json(
        dropped_astral,
        Some("nfkc_default_ignorable"),
        None,
        None,
        false,
        false,
        false,
        &[],
    )
    .expect("a valid fold");
    let folded_tag = json(&raw_tag);
    assert_eq!(folded_tag["text"], "xA");
    assert_eq!(folded_tag["utf16_length"], 2);
    assert_eq!(folded_tag["origins"], json!([0, 3]));
    assert_eq!(folded_tag["origin_ends"], Value::Null);
    assert_eq!(
        json(&core::unfold_spans_json(&raw_tag, "[[0, 1], [1, 2]]").expect("unfold")),
        json!([[0, 1], [3, 4]])
    );
    assert_eq!(js_slice(dropped_astral, 3, 4), "\u{FF21}");

    // Literal U+FFFD and ASCII newlines/controls stay intact (identity).
    let multiline = "line1\n\t\x00line2";
    let ascii = json(
        &core::fold_with_offsets_json(
            multiline,
            Some("nfkc_default_ignorable"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(ascii["text"], multiline);
    assert_eq!(ascii["origins"], Value::Null);
    let replacement = json(
        &core::fold_with_offsets_json(
            "a\u{FFFD}b",
            Some("nfkc_default_ignorable"),
            None,
            None,
            false,
            false,
            false,
            &[],
        )
        .expect("a valid fold"),
    );
    assert_eq!(replacement["text"], "a\u{FFFD}b");
    assert_eq!(replacement["origins"], Value::Null);
}

#[test]
fn nfkc_renderless_drops_a_literal_replacement_with_exact_utf16_offsets() {
    // `nfkc_renderless` intentionally drops literal `U+FFFD` as an evasion-fold
    // character while preserving exact UTF-16 origin coordinates.
    let raw = core::fold_with_offsets_json(
        "pass\u{FFFD}word_hash",
        Some("nfkc_renderless"),
        None,
        None,
        false,
        false,
        false,
        &[],
    )
    .expect("a valid fold");
    let evasion = json(&raw);
    assert_eq!(evasion["text"], "password_hash");
    assert_eq!(
        evasion["origins"],
        json!([0, 1, 2, 3, 5, 6, 7, 8, 9, 10, 11, 12, 13])
    );
    let mapped =
        json(&core::unfold_spans_json(&raw, "[[0, 13], [0, 8], [4, 13]]").expect("unfold"));
    assert_eq!(mapped, json!([[0, 14], [0, 9], [5, 14]]));
}

// --- input limits -------------------------------------------------------

#[test]
fn every_scrub_enforces_max_input_chars_on_its_identity_lane() {
    // An empty rule selection is the identity lane, so nothing here depends on
    // a rule firing: the cap is checked before the scan.
    let text = "four";
    let log_refused = core::scrub_log_text_with_limit(text, Some("[]"), Some(3.0), None, None);
    let log_redacted =
        core::scrub_log_text_with_limit(text, Some("[]"), Some(3.0), Some("redact"), None);
    assert_err(log_refused, ErrorCode::InputLimitExceeded);
    assert_eq!(log_redacted.expect("the redact policy answers"), "***");

    let pii_refused =
        core::scrub_pii_with_limit(text, Some("[]"), None, None, Some(3.0), None, None);
    let pii_redacted = core::scrub_pii_with_limit(
        text,
        Some("[]"),
        None,
        None,
        Some(3.0),
        Some("redact"),
        None,
    );
    assert_err(pii_refused, ErrorCode::InputLimitExceeded);
    assert_eq!(pii_redacted.expect("the redact policy answers"), "***");

    let secret_refused =
        core::scrub_secrets_with_limit(text, Some("[]"), None, Some(3.0), None, None);
    let secret_redacted =
        core::scrub_secrets_with_limit(text, Some("[]"), None, Some(3.0), Some("redact"), None);
    assert_err(secret_refused, ErrorCode::InputLimitExceeded);
    assert_eq!(secret_redacted.expect("the redact policy answers"), "***");
}

#[test]
fn an_unbounded_or_fitting_call_is_the_existing_scrub() {
    let text = concat!("json=\"sk_", "live_abcdefghijklmnopqrstuvwx\"");
    for max in [None, Some(text.chars().count() as f64)] {
        assert_eq!(
            core::scrub_secrets_with_limit(text, None, None, max, None, None)
                .expect("a valid call"),
            core::scrub_secrets(text, None, None).expect("the same scrub")
        );
        assert_eq!(
            core::scrub_log_text_with_limit(text, None, max, None, None).expect("a valid call"),
            core::scrub_log_text(text, None).expect("the same scrub")
        );
        assert_eq!(
            core::scrub_pii_with_limit(text, None, None, None, max, None, None)
                .expect("a valid call"),
            core::scrub_pii(text, None, None, None).expect("the same scrub")
        );
    }
}

#[test]
fn a_report_with_a_cap_refuses_and_never_fabricates_an_empty_accounting() {
    let text = "AKIAIOSFODNN7EXAMPLE";
    assert_err(
        core::scrub_secrets_report_with_limit(text, None, None, Some(4.0)),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        core::scrub_pii_report_with_limit(text, None, None, None, Some(4.0)),
        ErrorCode::InputLimitExceeded,
    );
    for report in [
        core::scrub_secrets_report_with_limit(text, None, None, None).expect("unbounded"),
        core::scrub_pii_report_with_limit(text, None, None, None, None).expect("unbounded"),
    ] {
        let report = json(&report);
        let spans = report["spans"].as_array().expect("a span list");
        assert!(
            !spans.is_empty(),
            "the unbounded report found the credential"
        );
        let (start, end) = span(&report, 0);
        assert_eq!(js_slice(text, start, end), text);
    }
}

#[test]
fn the_limit_options_are_validated_before_the_cap() {
    let text = "x".repeat(64);
    // Every refused scan clones the replacement, so an unaffordable one is a
    // bad argument on every call, reported before the cap could hide it.
    let oversized = "y".repeat(64 * 1024 + 1);
    assert_err(
        core::scrub_log_text_with_limit(
            &text,
            None,
            Some(1.0),
            Some("redact"),
            Some(oversized.as_str()),
        ),
        ErrorCode::InvalidArgument,
    );
    // A replacement under "throw" has no meaning.
    assert_err(
        core::scrub_secrets_with_limit(&text, None, None, Some(1.0), None, Some("***")),
        ErrorCode::InvalidArgument,
    );
    // An unknown action names the closed pair.
    let error = core::scrub_pii_with_limit(&text, None, None, None, Some(1.0), Some("nope"), None)
        .expect_err("an unknown action is refused");
    assert_eq!(error.code(), ErrorCode::InvalidArgument);
    assert!(
        error.message().contains("on_limit_exceeded"),
        "{}",
        error.message()
    );
}

#[test]
fn max_input_chars_rejects_an_unusable_number() {
    for value in [-1.0, 1.5, f64::INFINITY, f64::from(u32::MAX) + 1.0] {
        assert_err(
            core::validate_max_input_chars(Some(value)),
            ErrorCode::InvalidArgument,
        );
    }
    assert_eq!(
        core::validate_max_input_chars(Some(8.0)).expect("a usable cap"),
        Some(8)
    );
    assert_eq!(
        core::validate_max_input_chars(None).expect("an absent cap"),
        None
    );
}

#[test]
fn log_scrub_anchor_handoffs_and_repr_containers_fail_closed() {
    for (text, rules, expected) in [
        (
            "x-api-key: Authorization: Bearer abc sk_live_S3CRETMARK",
            Some("all"),
            "x-api-key: ***",
        ),
        (
            "x-api-key: Authorization: Bearer , sk_live_S3CRETMARK",
            Some("all"),
            "x-api-key: Authorization: Bearer ***",
        ),
        (
            "x-api-key: Authorization: Bearer abc, sk_live_S3CRETMARK",
            Some("all"),
            "x-api-key: ***",
        ),
        (
            "x-api-key: x_api_key=abc&sk_live_S3CRETMARK",
            Some("all"),
            "x-api-key: ***",
        ),
        (
            r#"{"hdr": "Cookie:\"sid=secret123\""}"#,
            Some(r#"["cookie_headers"]"#),
            r#"{"hdr": "Cookie:***"}"#,
        ),
        (
            r#"["access_token=\"ZK9SECRET\"", {"next": "safe"}]"#,
            Some("all"),
            r#"["access_token=\"***\"", {"next": "safe"}]"#,
        ),
        (
            r#"["x-api-key: Authorization: Bearer tok1", 3]"#,
            Some(r#"["api_key_headers","auth_headers_strict"]"#),
            r#"["x-api-key: Authorization: Bearer ***", 3]"#,
        ),
        (
            r#"["Authorization: foo\\", {"": null}]"#,
            Some(r#"["auth_headers_strict"]"#),
            r#"["Authorization: ***", {"": null}]"#,
        ),
        (
            r#"["Authorization: foo\\", {":": null}]"#,
            Some(r#"["auth_headers_strict"]"#),
            r#"["Authorization: ***", {":": null}]"#,
        ),
        (
            r#"["Authorization: foo\\", {"": {"\\": null}}]"#,
            Some(r#"["auth_headers_strict"]"#),
            r#"["Authorization: ***", {"": {"\\": null}}]"#,
        ),
        (
            r#"["x-api-key: access_token=\"tok1\"",3]"#,
            Some("all"),
            r#"["x-api-key: access_token=\"***\"",3]"#,
        ),
        (
            r#"["Authorization: x-api-key: tok1","safe"]"#,
            Some("all"),
            r#"["Authorization: x-api-key: ***","safe"]"#,
        ),
        (
            r#"["x-api-key: Authorization: Bearer tok1",{"next":["safe",{"a":1}]}]"#,
            Some(r#"["api_key_headers","auth_headers_strict"]"#),
            r#"["x-api-key: Authorization: Bearer ***",{"next":["safe",{"a":1}]}]"#,
        ),
        (
            r#"x-api-key: access_token="tok1\", 3}SECRET2"#,
            Some("all"),
            r#"x-api-key: access_token="***"#,
        ),
        (
            r#"x-api-key: access_token="tok1\", true]',SECRET2"#,
            Some("all"),
            r#"x-api-key: access_token="***"#,
        ),
        (
            "access_token=\\\"a\\\", \"\u{1}SECRET2\"",
            Some(r#"["oauth_tokens"]"#),
            "access_token=\\\"***\"",
        ),
        (
            "access_token=\\\"a\\\", \"bad\u{9}SECRET2\": true",
            Some(r#"["oauth_tokens"]"#),
            "access_token=\\\"***",
        ),
        (
            "access_token=\\\"a\\\", \"bad\\qSECRET2\"",
            Some(r#"["oauth_tokens"]"#),
            "access_token=\\\"***\"",
        ),
        (
            r#"x-api-key: access_token=\"tok1\", refresh_token=tok2"#,
            Some(r#"["api_key_headers","oauth_tokens"]"#),
            r#"x-api-key: access_token=\"***\", refresh_token=***"#,
        ),
        (
            r#"access_token=\\"tok1\\"|refresh_token=tok2"#,
            Some(r#"["oauth_tokens"]"#),
            r#"access_token=***|refresh_token=***"#,
        ),
        (
            "x-api-key: access_token=tok status=200, c=\"raw-secret\"",
            Some("all"),
            "x-api-key: ***",
        ),
        (
            "x-api-key: Authorization: Bearer tok, status=200, c=\"raw-secret\"",
            Some("all"),
            "x-api-key: ***",
        ),
        (
            "Authorization: access_token=tok status=200, c=\"raw-secret\"",
            Some("all"),
            "Authorization: ***",
        ),
        (
            "x-api-key: access_token=tok, status=200, next=1 refresh_token=tok2",
            Some(r#"["api_key_headers","oauth_tokens"]"#),
            "x-api-key: access_token=***, status=200, next=1 refresh_token=***",
        ),
    ] {
        let out = core::scrub_log_text(text, rules).expect("the scrub runs");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(
            core::scrub_log_text(&out, rules).expect("the fixed-point scrub runs"),
            out,
            "{text:?} is a one-call fixed point"
        );
        assert!(!out.contains("S3CRETMARK"));
        assert!(!out.contains("secret123"));
        assert!(!out.contains("ZK9SECRET"));
        assert!(!out.contains("tok1"));
        assert!(!out.contains("foo"));
        assert!(!out.contains("SECRET2"));
        assert!(!out.contains("raw-secret"));
    }
}
