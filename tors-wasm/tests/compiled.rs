//! Behavioural tests for `tors_wasm::compiled` over the portable JSON schema,
//! slicing spans in UTF-16 code units.

mod common;

use serde_json::{Value, json};
use tors_wasm::compiled::{KeyMatcher, Redactor};
use tors_wasm::core;
use tors_wasm::error::ErrorCode;

use common::{assert_err, js_slice, json as parse_json};

/// One portable spec and its pinned observations, shared with the Python and
/// `@azx-pbc/tors` suites so all three real entry points answer the same.
const PORTABLE_SPEC: &str = include_str!("../../tests/fixtures/redactor-portable-spec.json");

/// The shared cross-surface rule parity matrix, consumed unchanged here and
/// reused by the boundary tests below so surface-neutral scenarios live in one
/// place.
const RULE_PARITY_JSON: &str = include_str!("../../tests/redactor_rule_parity.json");

fn parity_case(name: &str) -> Value {
    let matrix: Value = serde_json::from_str(RULE_PARITY_JSON).expect("the matrix parses");
    matrix["cases"]
        .as_array()
        .expect("the cases array")
        .iter()
        .find(|case| case["name"] == name)
        .unwrap_or_else(|| panic!("unknown parity case {name}"))
        .clone()
}

fn parity_rules(name: &str) -> Value {
    json!({"rules": parity_case(name)["rules"]})
}

fn compiled(spec: Value) -> Redactor {
    Redactor::from_json(&spec.to_string()).expect("a valid spec")
}

/// The direct `scrub_log_text` rule selection matching one compiled `log:*`
/// builtin, so a compiled lane and the direct call can be compared at parity.
fn direct_log_rules(spec: &str) -> Option<&'static str> {
    match spec {
        "log:all" => Some("all"),
        "log:default" => Some("default"),
        "log:api_key_headers" => Some(r#"["api_key_headers"]"#),
        "log:auth_headers" => Some(r#"["auth_headers"]"#),
        "log:auth_headers_extended" => Some(r#"["auth_headers_extended"]"#),
        "log:auth_headers_strict" => Some(r#"["auth_headers_strict"]"#),
        "log:uri_query_creds_extended" => Some(r#"["uri_query_creds_extended"]"#),
        other => panic!("no direct log rule mapping for {other}"),
    }
}

/// A compiled key matcher asked its queries the way every case outside the
/// limit block asks them: none of those specs configures `max_input_chars`, so
/// a refusal there is a bug in the case rather than behaviour under test. The
/// fallible API and the cap itself are exercised by the limit cases below.
struct InCap(KeyMatcher);

impl InCap {
    fn is_sensitive(&self, key: &str) -> bool {
        self.0
            .is_sensitive(key)
            .expect("the query fits the compiled input cap")
    }

    fn matching_key(&self, key: &str) -> Option<String> {
        self.0
            .matching_key(key)
            .expect("the query fits the compiled input cap")
    }
}

fn matcher(spec: Value) -> InCap {
    InCap(KeyMatcher::from_json(&spec.to_string()).expect("a valid spec"))
}

/// A compiled key matcher queried through its fallible API, for the cases that
/// configure an input cap.
fn limited(spec: Value) -> KeyMatcher {
    KeyMatcher::from_json(&spec.to_string()).expect("a valid spec")
}

/// A report/span document's spans as `(start, end, rule)`. Accepts a report
/// object (`{"text", "counts", "spans"}`) or a bare span array.
fn spans(document: &Value) -> Vec<(usize, usize, String)> {
    let list = match document {
        Value::Array(items) => items,
        report => report["spans"].as_array().expect("a span list"),
    };
    list.iter()
        .map(|span| {
            (
                span["start"].as_u64().expect("start is an integer") as usize,
                span["end"].as_u64().expect("end is an integer") as usize,
                span["rule"].as_str().unwrap_or_default().to_owned(),
            )
        })
        .collect()
}

// --- the rule kinds -------------------------------------------------------

#[test]
fn every_rule_kind_compiles_and_scrubs() {
    let builtin = compiled(json!({"rules": [
        {"kind": "builtin", "name": "aws", "builtin": "secret:aws_access_key"}
    ]}));
    assert_eq!(
        builtin
            .scrub("key AKIAIOSFODNN7EXAMPLE end")
            .expect("a scan"),
        "key *** end"
    );

    let prefix = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-", "pk-"], "min_tail": 4}
    ]}));
    assert_eq!(
        prefix.scrub("account=sk-abc12345 end").expect("a scan"),
        "account=*** end"
    );
    assert_eq!(
        prefix.scrub("ask-abc12345").expect("a scan"),
        "ask-abc12345",
        "the default token left boundary keeps a marker inside a word"
    );

    let segment = compiled(json!({"rules": [{
        "kind": "segment",
        "name": "path",
        "segments": [
            {"kind": "literal", "value": "/"},
            {"kind": "delimited", "delim": "/", "charset": "path_seg"}
        ],
        "left_boundary": {"exclude": {"chars": ":/"}},
        "right_boundary": "none"
    }]}));
    assert_eq!(
        segment.scrub("file /var/app/x.py here").expect("a scan"),
        "file *** here"
    );
    assert_eq!(
        segment.scrub("https://host/v1/x").expect("a scan"),
        "https://host***"
    );

    let repeated = compiled(json!({"rules": [{
        "kind": "segment",
        "name": "pair",
        "segments": [{
            "kind": "repeat",
            "item": {"kind": "run", "charset": "digits", "min": 1, "max": 3},
            "min": 2,
            "max": 2,
            "sep": "-"
        }],
        "left_boundary": "none",
        "right_boundary": "none"
    }]}));
    assert_eq!(repeated.scrub("12-345").expect("a scan"), "***");

    let context = compiled(json!({"rules": [{
        "kind": "context",
        "name": "mrn",
        "phrases": ["mrn", "medical record no"],
        "value_segments": [
            {"kind": "run", "charset": {"chars": "0123456789AB-"}, "min": 6, "max": 10}
        ]
    }]}));
    assert_eq!(context.scrub("mrn 12345678").expect("a scan"), "mrn ***");
    assert_eq!(
        context
            .scrub("medical record no: AB-12345")
            .expect("a scan"),
        "medical record no: ***"
    );
    assert_eq!(
        context.scrub("mrn12345678").expect("a scan"),
        "mrn12345678",
        "the separator is required"
    );

    let kv = compiled(json!({"rules": [{
        "kind": "kv",
        "name": "creds",
        "keys": ["password", "api-key"],
        "anchors": ["query", "conninfo"]
    }]}));
    assert_eq!(
        kv.scrub("?password=hunter2&ok=1").expect("a scan"),
        "?password=***&ok=1"
    );
    assert_eq!(
        kv.scrub("api-key=abc;password=def").expect("a scan"),
        "api-key=***;password=***"
    );
    assert_eq!(
        kv.scrub("nopassword=abc").expect("a scan"),
        "nopassword=abc"
    );

    let kv_sub = compiled(json!({"rules": [{
        "kind": "kv",
        "name": "sub_creds",
        "keys": ["auth", "password", "key"],
        "key_match": "substring",
        "anchors": ["query", "conninfo", "json"],
        "allow_spaces": true,
        "quote_modes": ["double", "unquoted"]
    }]}));
    assert_eq!(
        kv_sub.scrub("auth_foo=SuperSecretPw").expect("a scan"),
        "auth_foo=***"
    );
    assert_eq!(
        kv_sub.scrub("password_hash=SuperSecretPw").expect("a scan"),
        "password_hash=***"
    );
    assert_eq!(
        kv_sub
            .scrub(r#"{"keyspace": "SuperSecretPw"}"#)
            .expect("a scan"),
        r#"{"keyspace": "***"}"#
    );
    assert_eq!(
        kv_sub.scrub("auth foo=SuperSecretPw").expect("a scan"),
        "auth foo=SuperSecretPw"
    );

    let literals = compiled(json!({"rules": [{
        "kind": "literals",
        "name": "known",
        "literals": ["cg-secret-one", "cg-secret-two"],
        "case_insensitive": true,
        "left_boundary": "token"
    }]}));
    assert_eq!(
        literals
            .scrub("CG-SECRET-ONE and cg-secret-two")
            .expect("a scan"),
        "*** and ***"
    );
    assert_eq!(
        literals.scrub("xcg-secret-one").expect("a scan"),
        "xcg-secret-one",
        "the token left boundary keeps a literal glued to word bytes"
    );
    assert_eq!(
        spans(&parse_json(
            &literals
                .find_spans_json("cg-secret-one", true)
                .expect("a scan")
        )),
        vec![(0, 13, "known".to_owned())]
    );
    assert!(literals.contains("cg-secret-one").expect("a scan"));

    let url = compiled(json!({"rules": [{
        "kind": "url",
        "name": "outbound",
        "schemes": ["https"],
        "allow_hosts": ["docs.example.test"]
    }]}));
    assert_eq!(
        url.scrub("see https://user:pw@example.test/x now")
            .expect("a scan"),
        "see *** now"
    );
    assert_eq!(
        url.scrub("see https://docs.example.test/x now")
            .expect("a scan"),
        "see https://docs.example.test/x now",
        "an allowlisted host keeps its URL in the clear"
    );
    assert_eq!(
        url.scrub("ftp://example.test/x").expect("a scan"),
        "ftp://example.test/x",
        "a scheme this rule did not configure is not a URL for it"
    );
}

// --- the url rule ---------------------------------------------------------

#[test]
fn url_rules_default_to_http_and_https() {
    let default = compiled(json!({"rules": [{"kind": "url", "name": "u"}]}));
    for (text, expected) in [
        ("http://example.test/x", "***"),
        ("HTTPS://example.test/a?b=c#d", "***"),
        ("mailto:ada@example.test", "mailto:ada@example.test"),
        ("ftp://example.test/x", "ftp://example.test/x"),
        ("plain prose", "plain prose"),
    ] {
        assert_eq!(
            default.scrub(text).expect("a scan"),
            expected,
            "only the configured schemes are URL tokens: {text}"
        );
    }
}

#[test]
fn url_rules_take_a_scheme_list_and_a_host_exemption_list() {
    let custom = compiled(json!({"rules": [{
        "kind": "url",
        "name": "ftp",
        "schemes": ["ftp", "sftp"],
        "allow_hosts": ["*.example.test"]
    }]}));
    assert_eq!(
        custom
            .scrub("get ftp://files.example.test/a")
            .expect("a scan"),
        "get ftp://files.example.test/a"
    );
    assert_eq!(
        custom
            .scrub("get ftp://files.example.test.evil.test/a")
            .expect("a scan"),
        "get ***",
        "a wildcard covers subdomain labels, never a suffix spoof"
    );
    assert_eq!(
        custom.scrub("get sftp://host/a").expect("a scan"),
        "get ***"
    );
    assert_eq!(
        custom.scrub("get https://host/a").expect("a scan"),
        "get https://host/a",
        "a scheme left out of the list is not a URL for this rule"
    );
    assert_eq!(
        custom
            .scrub("get ftp://user:pw@files.example.test/a")
            .expect("a scan"),
        "get ***",
        "a URL carrying userinfo is never exempt"
    );
}

#[test]
fn a_url_rule_refuses_what_it_cannot_carry() {
    for spec in [
        // `schemes` and `allow_hosts` carry documented defaults, so an explicit
        // `null` must be reported rather than read as one of them.
        json!({"rules": [{"kind": "url", "name": "u", "schemes": null}]}),
        json!({"rules": [{"kind": "url", "name": "u", "allow_hosts": null}]}),
        // An empty scheme list matches nothing, which is a rule that silently
        // does not redact.
        json!({"rules": [{"kind": "url", "name": "u", "schemes": []}]}),
        json!({"rules": [{"kind": "url", "name": "u", "schemes": [""]}]}),
        json!({"rules": [{"kind": "url", "name": "u", "schemes": ["ht tp"]}]}),
        json!({"rules": [{"kind": "url", "name": "u", "allow_hosts": ["evil test"]}]}),
        // There is no capture for a frame replacement and no narrower text for
        // a validator to judge.
        json!({"rules": [{"kind": "url", "name": "u", "validator": "ipv4"}]}),
        json!({"rules": [{"kind": "url", "name": "u", "capture": true}]}),
        json!({"rules": [{"kind": "url", "name": "u",
                          "replace": {"mode": "mask_capture"}}]}),
        json!({"rules": [{"kind": "url", "name": "u", "scheme": ["https"]}]}),
    ] {
        assert_err(
            Redactor::from_json(&spec.to_string()),
            ErrorCode::InvalidSpec,
        );
    }
}

#[test]
fn builtin_presets_select_a_whole_family_as_one_rule() {
    let log_all = compiled(json!({"rules": [
        {
            "kind": "builtin", "name": "family", "builtin": "log:all",
            "label": "family label"
        }
    ]}));
    assert_eq!(
        log_all.scrub("Bearer status-secret").expect("a scan"),
        "Bearer ***"
    );
    let report = parse_json(
        &log_all
            .find_spans_json("Bearer status-secret", true)
            .expect("a scan"),
    );
    assert_eq!(spans(&report), vec![(7, 20, "family".to_owned())]);
    assert_eq!(report[0]["label"], "family label");

    let secrets = compiled(json!({"rules": [
        {"kind": "builtin", "name": "secrets", "builtin": "secret:all"}
    ]}));
    assert_eq!(
        secrets
            .scrub("commit 0123456789abcdef0123456789abcdef01234567")
            .expect("a scan"),
        "commit ***"
    );

    let pii = compiled(json!({"rules": [
        {"kind": "builtin", "name": "pii", "builtin": "pii:all"}
    ]}));
    assert_eq!(
        pii.scrub("mail a@b.co card 4111111111111111")
            .expect("a scan"),
        "mail *** card ***"
    );

    // An invented alias is refused, and the message names every accepted
    // preset so a caller can correct the spelling.
    let error = Redactor::from_json(
        &json!({"rules": [
            {"kind": "builtin", "name": "x", "builtin": "log:none"}
        ]})
        .to_string(),
    )
    .err()
    .expect("an invented preset alias is refused");
    assert_eq!(error.code(), ErrorCode::InvalidRule);
    for preset in [
        "log:default",
        "log:all",
        "secret:default",
        "secret:all",
        "pii:default",
        "pii:structured",
        "pii:all",
    ] {
        assert!(error.message().contains(preset), "{}", error.message());
    }
}

#[test]
fn a_compiled_log_api_key_lane_masks_a_comma_ows_list() {
    // Both the named lane and the `log:all` preset run the same scanner in the
    // compiled single pass: a whole comma-OWS list is one credential span,
    // preserved prefixes traverse empty elements, and compact commas keep the
    // original pre-comma span geometry.
    for spec in ["log:api_key_headers", "log:all"] {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": "keys", "builtin": spec, "label": "api key"
        }]}));
        for (text, expected, masked) in [
            (
                "x-api-key: k1, k2 request_id=abc",
                "x-api-key: *** request_id=abc",
                "k1, k2",
            ),
            ("x-api-key: ***, , k2", "x-api-key: ***, , ***", "k2"),
            (
                "x-api-key: k1,, request_id=abc",
                "x-api-key: ***, request_id=abc",
                "k1,",
            ),
            (
                "x-api-key: k1, , request_id=abc",
                "x-api-key: ***, request_id=abc",
                "k1, ",
            ),
            // An astral scalar before the header occupies two UTF-16 units, so
            // slicing with the reported offsets recovers the list it replaced.
            (
                "\u{1f510} x-api-key: k1, k2 request_id=abc",
                "\u{1f510} x-api-key: *** request_id=abc",
                "k1, k2",
            ),
        ] {
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                expected,
                "{spec} {text:?}"
            );
            let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
            assert_eq!(report["text"], expected, "{spec} {text:?}");
            assert_eq!(report["counts"], json!({"keys": 1}), "{spec} {text:?}");
            let reported = spans(&report);
            assert_eq!(reported.len(), 1, "{spec} {text:?}");
            let (start, end, rule) = &reported[0];
            assert_eq!(rule, "keys", "{spec} {text:?}");
            assert_eq!(report["spans"][0]["label"], "api key", "{spec} {text:?}");
            assert_eq!(js_slice(text, *start, *end), masked, "{spec} {text:?}");
            assert_eq!(
                spans(&parse_json(
                    &redactor.find_spans_json(text, true).expect("a scan")
                )),
                reported,
                "{spec} {text:?} reports the same span list"
            );
            // The compiled lane leaves its own output alone, so a second pass
            // finds nothing to mask.
            assert_eq!(
                redactor.scrub(expected).expect("a scan"),
                expected,
                "{spec}"
            );
            assert!(
                spans(&parse_json(
                    &redactor.find_spans_json(expected, true).expect("a scan")
                ))
                .is_empty(),
                "{spec} {expected:?} is a fixed point"
            );
        }
    }

    // The lane is opt-in on the compiled surface too.
    let default = compiled(json!({"rules": [
        {"kind": "builtin", "name": "keys", "builtin": "log:default"}
    ]}));
    let list = "x-api-key: k1, k2 request_id=abc";
    assert_eq!(default.scrub(list).expect("a scan"), list);
    assert!(
        spans(&parse_json(
            &default.find_spans_json(list, true).expect("a scan")
        ))
        .is_empty()
    );
}

#[test]
fn compiled_log_query_fixed_points_emit_zero_spans_while_conninfo_alone_owns_them() {
    for spec in ["log:api_key_headers", "log:all"] {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": "cred", "builtin": spec
        }]}));
        for text in [
            "?api_key=***",
            "?api_key=*** rejected",
            "?api_key=\u{00a0}*** trailing",
        ] {
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                text,
                "{spec} {text:?}"
            );
            let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
            assert_eq!(report["text"], text, "{spec} {text:?}");
            assert_eq!(report["counts"], json!({}), "{spec} {text:?}");
            assert!(spans(&report).is_empty(), "{spec} {text:?}");
            assert!(
                spans(&parse_json(
                    &redactor.find_spans_json(text, true).expect("a scan")
                ))
                .is_empty(),
                "{spec} {text:?}"
            );
            assert!(!redactor.contains(text).expect("a scan"), "{spec} {text:?}");
            assert_eq!(
                parse_json(&redactor.matched_labels_json(text).expect("a scan")),
                json!([]),
                "{spec} {text:?}"
            );
        }
        let text = "GET https://x/v1?api_key=tok_secret rejected";
        let expected = "GET https://x/v1?api_key=*** rejected";
        assert_eq!(redactor.scrub(text).expect("a scan"), expected, "{spec}");
        assert_eq!(
            core::scrub_log_text(text, direct_log_rules(spec)).expect("the direct scrub runs"),
            expected,
            "{spec}"
        );
        let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
        assert_eq!(report["counts"], json!({"cred": 1}), "{spec}");
        let reported = spans(&report);
        assert_eq!(reported.len(), 1, "{spec}");
        let (start, end, rule) = &reported[0];
        assert_eq!(rule, "cred", "{spec}");
        assert_eq!(js_slice(text, *start, *end), "tok_secret", "{spec}");
        assert_eq!(
            spans(&parse_json(
                &redactor.find_spans_json(text, true).expect("a scan")
            )),
            reported,
            "{spec}"
        );
    }

    for spec in [
        "log:default",
        "log:uri_query_creds_extended",
        "log:uri_query_creds_bare",
    ] {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": "cred", "builtin": spec
        }]}));
        for text in ["?api_key=***", "?api_key=*** rejected"] {
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                text,
                "{spec} {text:?}"
            );
            let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
            assert_eq!(report["counts"], json!({"cred": 1}), "{spec} {text:?}");
            let reported = spans(&report);
            assert_eq!(reported.len(), 1, "{spec} {text:?}");
            let (start, end, rule) = &reported[0];
            assert_eq!(rule, "cred", "{spec} {text:?}");
            assert_eq!(js_slice(text, *start, *end), "***", "{spec} {text:?}");
            assert!(redactor.contains(text).expect("a scan"), "{spec} {text:?}");
        }
    }

    let all =
        compiled(json!({"rules": [{"kind": "builtin", "name": "all", "builtin": "log:all"}]}));
    for (text, expected, slices) in [
        (
            "{\"url\": \"https://x?api_key=tok\", \"status\": 401}",
            "{\"url\": \"https://x?api_key=***\", \"status\": 401}",
            vec!["tok"],
        ),
        (
            "{\"url\":\"https://x?api_key=tok\",\"next\":\"https://y?token=secret&ok=1\"}",
            "{\"url\":\"https://x?api_key=***\",\"next\":\"https://y?token=***&ok=1\"}",
            vec!["tok", "secret"],
        ),
        (
            "{\"url\":\"https://x?api_key=abc;password=secret\", \"status\": 401}",
            "{\"url\":\"https://x?api_key=***\", \"status\": 401}",
            vec!["abc;password=secret"],
        ),
        (
            "curl -H 'GET https://x/v1?api_key=tok_secret' https://y",
            "curl -H 'GET https://x/v1?api_key=***' https://y",
            vec!["tok_secret"],
        ),
        (
            "?api_key=\u{00a0}\u{1f510}secret trailing",
            "?api_key=\u{00a0}*** trailing",
            vec!["\u{1f510}secret"],
        ),
        (
            "GET https://x?api_key=\"a&token=secret\" rejected",
            "GET https://x?api_key=\"***\" rejected",
            vec!["a&token=secret"],
        ),
    ] {
        let out = all.scrub(text).expect("a scan");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(
            out,
            core::scrub_log_text(text, direct_log_rules("log:all")).expect("the direct scrub runs")
        );
        if text.starts_with('{') {
            assert_eq!(
                parse_json(&out),
                parse_json(expected),
                "{text:?} is valid JSON"
            );
        }
        let report = parse_json(&all.scrub_report_json(text).expect("a report"));
        let reported = spans(&report);
        let sliced: Vec<String> = reported
            .iter()
            .map(|(start, end, _)| js_slice(text, *start, *end))
            .collect();
        assert_eq!(sliced, slices, "{text:?}");
        assert_eq!(
            spans(&parse_json(
                &all.find_spans_json(text, true).expect("a scan")
            )),
            reported,
            "{text:?}"
        );
    }
}

#[test]
fn compiled_log_query_and_correlation_tails_slice_utf16_spans() {
    let all =
        compiled(json!({"rules": [{"kind": "builtin", "name": "cred", "builtin": "log:all"}]}));
    let strict = compiled(json!({"rules": [{
        "kind": "builtin", "name": "cred", "builtin": "log:auth_headers_strict"
    }]}));
    for (text, expected, slices) in [
        (
            "\u{1f510} GET https://x/v1?api_key=tok_secret rejected",
            "\u{1f510} GET https://x/v1?api_key=*** rejected",
            vec!["tok_secret"],
        ),
        (
            "\u{1f510} Authorization: Bearer~2cfeea2142b1&hunter2secret",
            "\u{1f510} Authorization: Bearer~2cfeea2142b1&***",
            vec!["hunter2secret"],
        ),
        (
            "\u{1f510} Authorization: Bearer super_secret_token_987654321 :: 401",
            "\u{1f510} Authorization: Bearer *** :: 401",
            vec!["super_secret_token_987654321"],
        ),
        (
            "\u{1f510} ?authorization=Bearer~2cfeea2142b1 :: 401SECRET",
            "\u{1f510} ?authorization=Bearer~2cfeea2142b1 ***",
            vec![":: 401SECRET"],
        ),
    ] {
        assert_eq!(all.scrub(text).expect("a scan"), expected, "{text:?}");
        assert_eq!(
            all.scrub(text).expect("a scan"),
            core::scrub_log_text(text, direct_log_rules("log:all")).expect("the direct scrub runs")
        );
        let report = parse_json(&all.scrub_report_json(text).expect("a report"));
        let reported = spans(&report);
        let sliced: Vec<String> = reported
            .iter()
            .map(|(start, end, _)| js_slice(text, *start, *end))
            .collect();
        assert_eq!(sliced, slices, "{text:?}");
        assert_eq!(
            spans(&parse_json(
                &all.find_spans_json(text, true).expect("a scan")
            )),
            reported,
            "{text:?}"
        );
    }
    for text in [
        "\u{1f510} ?api_key=*** rejected",
        "\u{1f510} Authorization: Bearer~2cfeea2142b1 :: 401",
        "\u{1f510} ?authorization=Bearer~2cfeea2142b1 rejected",
    ] {
        assert_eq!(all.scrub(text).expect("a scan"), text, "{text:?}");
        let report = parse_json(&all.scrub_report_json(text).expect("a report"));
        assert!(spans(&report).is_empty(), "{text:?}");
        assert!(!all.contains(text).expect("a scan"), "{text:?}");
    }
    let correlation = "Authorization: Bearer~2cfeea2142b1 :: 401";
    assert_eq!(strict.scrub(correlation).expect("a scan"), correlation);
    assert_eq!(
        strict
            .scrub("\u{1f510} Authorization: Bearer~2cfeea2142b1 :: 401")
            .expect("a scan"),
        "\u{1f510} Authorization: Bearer~2cfeea2142b1 :: 401"
    );
    assert_eq!(
        strict
            .scrub("\u{1f510} Authorization: Bearer~2cfeea2142b1 :: 401 : ) )SECRETMARK42")
            .expect("a scan"),
        "\u{1f510} Authorization: Bearer~2cfeea2142b1 ***"
    );
    for spec in [
        "log:auth_headers",
        "log:auth_headers_extended",
        "log:auth_headers_strict",
        "log:all",
    ] {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": "cred", "builtin": spec
        }]}));
        let literal = "Authorization: Bearer super_secret_token_987654321 :: 401";
        assert_eq!(
            redactor.scrub(literal).expect("a scan"),
            "Authorization: Bearer *** :: 401",
            "{spec}"
        );
        let report = parse_json(&redactor.scrub_report_json(literal).expect("a report"));
        let reported = spans(&report);
        assert_eq!(reported.len(), 1, "{spec}");
        let (start, end, _) = &reported[0];
        assert_eq!(
            js_slice(literal, *start, *end),
            "super_secret_token_987654321",
            "{spec}"
        );
    }
}

#[test]
fn compiled_log_boundaries_keep_utf16_spans_and_valid_json() {
    let all =
        compiled(json!({"rules": [{"kind": "builtin", "name": "all", "builtin": "log:all"}]}));
    let strict = compiled(json!({"rules": [{
        "kind": "builtin", "name": "strict", "builtin": "log:auth_headers_strict"
    }]}));

    for (redactor, text, expected, slice) in [
        (
            &all,
            "\u{1f510} GET https://x?api_key=\\tSECRETMARK42 rejected",
            "\u{1f510} GET https://x?api_key=\\t*** rejected",
            "SECRETMARK42",
        ),
        (
            &strict,
            "\u{1f510} Authorization: Bearer abcdef123456 :: 401 \"ApiKey SECRETMARK42\"",
            "\u{1f510} Authorization: Bearer ***",
            "abcdef123456 :: 401 \"ApiKey SECRETMARK42\"",
        ),
        (
            &strict,
            "\u{1f510} Authorization: Bearer abcdef123456 :: 401 \"Bearer ***\"",
            "\u{1f510} Authorization: Bearer *** :: 401 \"Bearer ***\"",
            "abcdef123456",
        ),
    ] {
        let out = redactor.scrub(text).expect("a scan");
        assert_eq!(out, expected, "{text:?}");
        assert!(!out.contains("SECRETMARK42"), "{text:?}");
        assert_eq!(redactor.scrub(&out).expect("a scan"), out, "{text:?}");
        let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
        let reported = spans(&report);
        assert_eq!(reported.len(), 1, "{text:?}: {reported:?}");
        assert_eq!(js_slice(text, reported[0].0, reported[0].1), slice);
    }

    let json_text = "{\"note\":\"\u{1f510}\",\"url\": \"https://x?password=secret\", \"token\": \"SECRETMARK42\"}";
    let json_expected = "{\"note\":\"\u{1f510}\",\"url\": \"https://x?password=***\"}";
    let out = all.scrub(json_text).expect("a scan");
    assert_eq!(out, json_expected);
    assert_eq!(parse_json(&out), parse_json(json_expected));
    assert_eq!(all.scrub(&out).expect("a scan"), out);
    let report = parse_json(&all.scrub_report_json(json_text).expect("a report"));
    let reported = spans(&report);
    assert_eq!(reported.len(), 1);
    assert_eq!(
        js_slice(json_text, reported[0].0, reported[0].1),
        "secret\", \"token\": \"SECRETMARK42"
    );

    let nested_text = "{\"note\":\"\u{1f510}\",\"request\":{\"url\":\"https://x?password=secret\",\"method\":\"POST\"},\"status\":200}";
    let nested_expected = "{\"note\":\"\u{1f510}\",\"request\":{\"url\":\"https://x?password=***\",\"method\":\"POST\"},\"status\":200}";
    let out = all.scrub(nested_text).expect("a scan");
    assert_eq!(out, nested_expected);
    assert_eq!(parse_json(&out), parse_json(nested_expected));
    assert_eq!(all.scrub(&out).expect("a scan"), out);
    let report = parse_json(&all.scrub_report_json(nested_text).expect("a report"));
    let reported = spans(&report);
    assert_eq!(reported.len(), 1);
    assert_eq!(
        js_slice(nested_text, reported[0].0, reported[0].1),
        "secret"
    );

    let owner = compiled(json!({"rules": [
        {"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers"}
    ]}));
    let owner_text = "\u{1f510} ?api_key=abc&Authorization: Bearer;password=secret";
    assert_eq!(
        owner.scrub(owner_text).expect("a scan"),
        "\u{1f510} ?api_key=***"
    );
    let reported = spans(&parse_json(
        &owner.find_spans_json(owner_text, true).expect("a scan"),
    ));
    assert_eq!(reported.len(), 1);
    assert_eq!(
        js_slice(owner_text, reported[0].0, reported[0].1),
        "abc&Authorization: Bearer;password=secret"
    );
    let composed = compiled(json!({"rules": [
        {"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers"},
        {
            "kind": "builtin", "name": "lp", "builtin": "log:libpq_conninfo_creds",
            "priority": 10, "replace": "[LIB]"
        }
    ]}));
    assert_eq!(
        composed.scrub(owner_text).expect("a scan"),
        "\u{1f510} ?api_key=***"
    );
    let reported = spans(&parse_json(
        &composed.find_spans_json(owner_text, true).expect("a scan"),
    ));
    assert_eq!(reported.len(), 1);
    assert_eq!(reported[0].2, "keys");
    assert_eq!(
        parse_json(&composed.matched_labels_json(owner_text).expect("labels")),
        json!(["keys"])
    );

    for replacement in ["REDACTED", "[REDACTED]"] {
        let staged = compiled(json!({
            "rules": [
                {
                    "kind": "builtin", "name": "keys", "builtin": "log:api_key_headers",
                    "allow_prefixes": ["sk-"], "replace": replacement, "stage": 0
                },
                {
                    "kind": "builtin", "name": "query",
                    "builtin": "log:uri_query_creds_extended", "stage": 1
                }
            ],
            "max_rounds": 2
        }));
        let text = "\u{1f510} GET https://x?api_key=other";
        let expected = format!("\u{1f510} GET https://x?api_key={replacement}");
        assert_eq!(staged.scrub(text).expect("a scan"), expected);
        assert_eq!(
            staged
                .scrub_folded(text, Some("ascii_printable"), None, None, &[])
                .expect("a folded scan"),
            expected
        );
        assert_eq!(staged.scrub(&expected).expect("a scan"), expected);
        let report = parse_json(&staged.scrub_report_json(text).expect("a report"));
        assert_eq!(report["text"], expected);
        assert_eq!(report["counts"], json!({"keys": 1}));
        let reported = spans(&report);
        assert_eq!(reported.len(), 1);
        assert_eq!(reported[0].2, "keys");
        assert_eq!(js_slice(text, reported[0].0, reported[0].1), "other");
        assert_eq!(
            parse_json(&staged.matched_labels_json(text).expect("labels")),
            json!(["keys"])
        );
    }
}

#[test]
fn composed_builtins_gate_handoffs_and_preserve_repr_frames() {
    let builtin = |spec: &str| {
        compiled(json!({"rules": [
            {"kind": "builtin", "name": "lane", "builtin": spec}
        ]}))
    };

    let standalone = builtin("log:api_key_headers");
    for (text, expected) in [
        ("x-api-key: Cookie: sid=secret123", "x-api-key: ***"),
        ("x-api-key: access_token=prefix secret123", "x-api-key: ***"),
        ("x-api-key: access_token=secret123", "x-api-key: ***"),
    ] {
        assert_eq!(
            standalone.scrub(text).expect("a scan"),
            expected,
            "{text:?}"
        );
        assert_eq!(
            standalone.scrub(expected).expect("a scan"),
            expected,
            "{text:?} is a fixed point"
        );
    }

    let legacy_only = compiled(json!({"rules": [
        {"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers"},
        {"kind": "builtin", "name": "auth", "builtin": "log:auth_headers"}
    ]}));
    assert_eq!(
        legacy_only
            .scrub("x-api-key: Authorization: Bearer secret123")
            .expect("a scan"),
        "x-api-key: ***"
    );

    let paired = compiled(json!({"rules": [
        {"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers"},
        {"kind": "builtin", "name": "oauth", "builtin": "log:oauth_tokens"},
        {"kind": "builtin", "name": "cookies", "builtin": "log:cookie_headers"},
        {"kind": "builtin", "name": "strict", "builtin": "log:auth_headers_strict"}
    ]}));
    for (text, expected) in [
        (
            "x-api-key: access_token=secret123",
            "x-api-key: access_token=***",
        ),
        ("x-api-key: access_token=prefix secret123", "x-api-key: ***"),
        (
            r#"x-api-key: Cookie: "sid=tok1""#,
            r#"x-api-key: Cookie: "***""#,
        ),
        (r#"x-api-key: Cookie: "sid=tok1" secret2"#, "x-api-key: ***"),
        (
            "x-api-key: Authorization: Bearer secret123",
            "x-api-key: Authorization: Bearer ***",
        ),
        (
            "x-api-key: access_token=tok status=200, c=\"raw-secret\"",
            "x-api-key: ***",
        ),
        (
            "x-api-key: Authorization: Bearer tok, status=200, c=\"raw-secret\"",
            "x-api-key: ***",
        ),
        (
            "Authorization: access_token=tok status=200, c=\"raw-secret\"",
            "Authorization: ***",
        ),
        (
            "x-api-key: access_token=tok, status=200, next=1 refresh_token=tok2",
            "x-api-key: access_token=***, status=200, next=1 refresh_token=***",
        ),
    ] {
        assert_eq!(paired.scrub(text).expect("a scan"), expected, "{text:?}");
        assert_eq!(
            paired.scrub(expected).expect("a scan"),
            expected,
            "{text:?} is a fixed point"
        );
    }

    let staged_forward = compiled(json!({"rules": [
        {"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers", "stage": 0},
        {"kind": "builtin", "name": "oauth", "builtin": "log:oauth_tokens", "stage": 1},
        {"kind": "builtin", "name": "cookies", "builtin": "log:cookie_headers", "stage": 1},
        {"kind": "builtin", "name": "strict", "builtin": "log:auth_headers_strict", "stage": 1}
    ]}));
    let staged_reverse = compiled(json!({"rules": [
        {"kind": "builtin", "name": "oauth", "builtin": "log:oauth_tokens", "stage": 0},
        {"kind": "builtin", "name": "cookies", "builtin": "log:cookie_headers", "stage": 0},
        {"kind": "builtin", "name": "strict", "builtin": "log:auth_headers_strict", "stage": 0},
        {"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers", "stage": 1}
    ]}));
    for text in [
        "x-api-key: access_token=prefix secret123\nx-api-key: Cookie: \"sid=tok1\" secret2\nx-api-key: Authorization: Custom secret789",
        "x-api-key: access_token=secret123\nx-api-key: Cookie: \"sid=tok1\"\nx-api-key: Authorization: Bearer secret789",
    ] {
        let forward = staged_forward.scrub(text).expect("a scan");
        let reverse = staged_reverse.scrub(text).expect("a scan");
        assert_eq!(forward, reverse, "{text:?} is stage-order independent");
        assert!(
            !forward.contains("secret123")
                && !forward.contains("secret2")
                && !forward.contains("secret789")
                && !forward.contains("tok1"),
            "{text:?} leaked credential material: {forward:?}"
        );
        assert_eq!(
            staged_forward.scrub(&forward).expect("a scan"),
            forward,
            "{text:?} is a fixed point"
        );
        let report = parse_json(&staged_forward.scrub_report_json(text).expect("a report"));
        assert_eq!(report["text"], forward, "{text:?} report text");
        let resolved = parse_json(&staged_forward.find_spans_json(text, true).expect("a scan"));
        assert_eq!(spans(&resolved), spans(&report), "{text:?} span agreement");
    }

    let family = builtin("log:all");
    let repr = r#"{'payload': '{"hdr": "Authorization: CustomScheme token=\\"raw-secret\\"", "next": "safe"}'}"#;
    let expected = r#"{'payload': '{"hdr": "Authorization: ***", "next": "safe"}'}"#;
    assert_eq!(family.scrub(repr).expect("a scan"), expected);
    assert_eq!(family.scrub(expected).expect("a scan"), expected);
    let report = parse_json(&family.scrub_report_json(repr).expect("a report"));
    assert_eq!(report["text"], expected);
}

#[test]
fn a_compiled_bare_bearer_lane_masks_delimiter_terminated_tokens_with_utf16_spans() {
    // The four reported shapes reach the compiled builtins whole. The isolated
    // bare lanes leave the surrounding prose untouched; the whole-log preset
    // also runs the query lane, which masks the scheme in the callback URL, so
    // no plaintext credential survives either way.
    let lane = |spec: &str| {
        compiled(json!({"rules": [
            {"kind": "builtin", "name": "bearer", "builtin": spec, "label": "bearer"}
        ]}))
    };
    for spec in ["log:bare_bearer", "log:bare_bearer_strict"] {
        let redactor = lane(spec);
        for (text, expected) in [
            (
                "upstream said Bearer abc123secret: token expired",
                "upstream said Bearer ***: token expired",
            ),
            ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
            ("Bearer abc123secret#", "Bearer ***#"),
            (
                "callback url=https://api.test/cb?auth=Bearer abc123secret&",
                "callback url=https://api.test/cb?auth=Bearer ***&",
            ),
        ] {
            let scrubbed = redactor.scrub(text).expect("a scan");
            assert_eq!(scrubbed, expected, "{spec} {text:?}");
            assert!(!scrubbed.contains("abc123secret"), "{spec} {text:?}");
        }
    }
    let family = lane("log:all");
    for (text, expected) in [
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer ***: token expired",
        ),
        ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
        ("Bearer abc123secret#", "Bearer ***#"),
        (
            "callback url=https://api.test/cb?auth=Bearer abc123secret&",
            "callback url=https://api.test/cb?auth=*** ***&",
        ),
    ] {
        let scrubbed = family.scrub(text).expect("a scan");
        assert_eq!(scrubbed, expected, "log:all {text:?}");
        assert!(!scrubbed.contains("abc123secret"), "log:all {text:?}");
    }

    // A punctuation delimiter after the credential must not shift the span: a
    // non-ASCII prefix (two UTF-16 units for an astral scalar, one for an
    // accented letter) makes the byte and code-unit offsets differ, so the
    // exact reported bounds and the slice back out of the input both prove the
    // unit. The masked form is its own fixed point on every lane.
    for spec in ["log:bare_bearer", "log:bare_bearer_strict", "log:all"] {
        let redactor = lane(spec);
        for (text, expected, start, end) in [
            (
                "\u{1f510} retry with Bearer abc123secret!",
                "\u{1f510} retry with Bearer ***!",
                21,
                33,
            ),
            (
                "\u{e9} Bearer abc123secret: tail",
                "\u{e9} Bearer ***: tail",
                9,
                21,
            ),
            (
                "\u{65e5}\u{672c}\u{8a9e} Bearer abc123secret#",
                "\u{65e5}\u{672c}\u{8a9e} Bearer ***#",
                11,
                23,
            ),
            (
                "\u{1f510}\u{e9} Bearer abc123secret&",
                "\u{1f510}\u{e9} Bearer ***&",
                11,
                23,
            ),
        ] {
            let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
            assert_eq!(report["text"], expected, "{spec} {text:?}");
            let reported = spans(&report);
            assert_eq!(
                reported,
                vec![(start, end, "bearer".to_owned())],
                "{spec} {text:?}"
            );
            assert_eq!(
                js_slice(text, start, end),
                "abc123secret",
                "{spec} {text:?}"
            );
            assert_eq!(
                spans(&parse_json(
                    &redactor.find_spans_json(text, true).expect("a scan")
                )),
                reported,
                "{spec} {text:?} reports one span list"
            );
            assert!(
                !redactor.contains(expected).expect("a scan"),
                "{spec} {expected:?}"
            );
        }
    }
}

#[test]
fn strict_auth_prefix_allowlist_does_not_exempt_later_list_elements() {
    // A prefix exemption on the leading element of a bare comma-OWS list must
    // not spare the elements after it, on the named lane and through the
    // whole-log preset alike.
    for spec in ["log:auth_headers_strict", "log:all"] {
        for (prefixes, text, expected, masked) in [
            (
                json!(["CustomScheme public-"]),
                "Authorization: CustomScheme public-a, secret-b",
                "Authorization: CustomScheme public-a, ***",
                "secret-b",
            ),
            (
                json!(["CustomScheme public-"]),
                "Authorization: CustomScheme public-a, token=secret",
                "Authorization: CustomScheme public-a, ***",
                "token=secret",
            ),
            (
                json!(["public-"]),
                "Authorization: public-a, secret-b",
                "Authorization: public-a, ***",
                "secret-b",
            ),
            // An astral scalar before the header occupies two UTF-16 units, so
            // slicing with the reported offsets recovers the masked element.
            (
                json!(["CustomScheme public-"]),
                "\u{1f510} Authorization: CustomScheme public-a, secret-b",
                "\u{1f510} Authorization: CustomScheme public-a, ***",
                "secret-b",
            ),
        ] {
            let redactor = compiled(json!({"rules": [{
                "kind": "builtin", "name": "auth", "builtin": spec,
                "allow_prefixes": prefixes,
            }]}));
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                expected,
                "{spec} {text:?}"
            );
            assert!(redactor.contains(text).expect("a scan"), "{spec} {text:?}");
            let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
            assert_eq!(report["text"], expected, "{spec} {text:?}");
            assert_eq!(report["counts"], json!({"auth": 1}), "{spec} {text:?}");
            let reported = spans(&report);
            assert_eq!(reported.len(), 1, "{spec} {text:?}");
            assert_eq!(reported[0].2, "auth", "{spec} {text:?}");
            assert_eq!(
                js_slice(text, reported[0].0, reported[0].1),
                masked,
                "{spec} {text:?}"
            );
            assert_eq!(
                spans(&parse_json(
                    &redactor.find_spans_json(text, true).expect("a scan")
                )),
                reported,
                "{spec} {text:?} reports one span list"
            );
            // The exemption and the masked elements are a fixed point.
            assert_eq!(
                redactor.scrub(expected).expect("a scan"),
                expected,
                "{spec}"
            );
            assert!(!redactor.contains(expected).expect("a scan"), "{spec}");
            assert!(
                spans(&parse_json(
                    &redactor.find_spans_json(expected, true).expect("a scan")
                ))
                .is_empty(),
                "{spec} {expected:?} is a fixed point"
            );
        }
    }
}

#[test]
fn strict_auth_prefix_allowlist_judges_each_list_element() {
    for spec in ["log:auth_headers_strict", "log:all"] {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": "auth", "builtin": spec,
            "allow_prefixes": ["CustomScheme public-"],
            "allow_exact": ["also-ok"],
        }]}));
        let text =
            "Authorization: CustomScheme public-a, also-ok, secret-1, secret-2 request_id=abc";
        let expected = "Authorization: CustomScheme public-a, also-ok, ***, *** request_id=abc";
        assert_eq!(redactor.scrub(text).expect("a scan"), expected, "{spec}");
        let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
        assert_eq!(report["counts"], json!({"auth": 2}), "{spec}");
        let masked: Vec<String> = spans(&report)
            .iter()
            .map(|(start, end, _)| js_slice(text, *start, *end))
            .collect();
        assert_eq!(masked, ["secret-1", "secret-2"], "{spec}");
        assert_eq!(
            redactor.scrub(expected).expect("a scan"),
            expected,
            "{spec}"
        );

        // A compact comma and a quoted parameter's own commas are element
        // boundaries the splitter respects.
        let splitter = compiled(json!({"rules": [{
            "kind": "builtin", "name": "auth", "builtin": spec,
            "allow_prefixes": ["CustomScheme public-"],
        }]}));
        for (text, expected) in [
            (
                "Authorization: CustomScheme public-a,token=secret",
                "Authorization: CustomScheme public-a,***",
            ),
            (
                r#"Authorization: CustomScheme public-a,token="secret,with,commas",other=secret"#,
                r#"Authorization: CustomScheme public-a,***,***"#,
            ),
            (
                r"Authorization: CustomScheme public-a\,private, secret",
                r"Authorization: CustomScheme public-a\,private, ***",
            ),
        ] {
            assert_eq!(
                splitter.scrub(text).expect("a scan"),
                expected,
                "{spec} {text:?}"
            );
            assert_eq!(
                splitter.scrub(expected).expect("a scan"),
                expected,
                "{spec} {text:?} is a fixed point"
            );
        }
    }
}

#[test]
fn strict_auth_allowlists_keep_atomic_credentials_whole() {
    for spec in ["log:auth_headers_strict", "log:all"] {
        let exempting = |prefixes: Value| {
            compiled(json!({"rules": [{
                "kind": "builtin", "name": "auth", "builtin": spec,
                "allow_prefixes": prefixes,
            }]}))
        };

        // A quoted value is one credential: it masks whole when the exemption
        // does not match it, and an exemption that does match covers it whole
        // instead of splitting at its quoted comma.
        let quoted = r#"Authorization: CustomScheme "public-a, secret-b""#;
        assert_eq!(
            exempting(json!(["CustomScheme public-"]))
                .scrub(quoted)
                .expect("a scan"),
            "Authorization: ***",
            "{spec}"
        );
        for text in [
            quoted,
            r#"Authorization: CustomScheme "public-a", secret-b"#,
        ] {
            let redactor = exempting(json!([r#"CustomScheme "public-"#]));
            let expected = if spec == "log:all" {
                "Authorization: CustomScheme ***"
            } else {
                text
            };
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                expected,
                "{spec} {text:?}"
            );
            assert_eq!(
                redactor.contains(text).expect("a scan"),
                spec == "log:all",
                "{spec} {text:?}"
            );
        }

        // A `#auth-param` list is one structured credential, so an exemption
        // that matches it covers the whole value and never takes it apart.
        // Under `log:all`, an exempt strict candidate falls back to the
        // non-strict credential-only span, whose subject excludes the scheme.
        let params = "Authorization: CustomScheme public-a=1, secret-b=2";
        let expected_params = if spec == "log:all" {
            "Authorization: CustomScheme ***"
        } else {
            params
        };
        assert_eq!(
            exempting(json!(["CustomScheme public-"]))
                .scrub(params)
                .expect("a scan"),
            expected_params,
            "{spec}"
        );

        // A whole-value exemption is atomic in both spellings, even when a
        // prefix entry also matches.
        let text = "Authorization: CustomScheme public-a, secret-b";
        for prefixes in [json!([]), json!(["CustomScheme public-"])] {
            let redactor = compiled(json!({"rules": [{
                "kind": "builtin", "name": "auth", "builtin": spec,
                "allow_exact": ["CustomScheme public-a, secret-b"],
                "allow_prefixes": prefixes,
            }]}));
            if spec == "log:all" {
                assert_eq!(
                    redactor.scrub(text).expect("a scan"),
                    "Authorization: CustomScheme ***",
                    "{spec}"
                );
                assert!(redactor.contains(text).expect("a scan"), "{spec}");
                assert_eq!(
                    spans(&parse_json(
                        &redactor.find_spans_json(text, true).expect("a scan")
                    )),
                    vec![(28, 46, "auth".to_owned())],
                    "{spec}"
                );
                continue;
            }
            assert_eq!(redactor.scrub(text).expect("a scan"), text, "{spec}");
            assert!(!redactor.contains(text).expect("a scan"), "{spec}");
            assert!(
                spans(&parse_json(
                    &redactor.find_spans_json(text, true).expect("a scan")
                ))
                .is_empty(),
                "{spec} reports no span for a whole-value exemption"
            );
        }
    }
}

#[test]
fn compiled_ambiguous_unknown_scheme_spans_are_whole_and_atomic() {
    let extended = compiled(json!({"rules": [{
        "kind": "builtin", "name": "auth", "builtin": "log:auth_headers_extended"
    }]}));
    let text = "Authorization: AbcdefGhijKlmnop token=SECRETALPHA";
    assert_eq!(extended.scrub(text).expect("a scan"), "Authorization: ***");
    assert_eq!(
        spans(&parse_json(
            &extended.find_spans_json(text, true).expect("a scan")
        )),
        vec![(15, 49, "auth".to_owned())]
    );
    assert_eq!(js_slice(text, 15, 49), "AbcdefGhijKlmnop token=SECRETALPHA");
    let marker = "Authorization: AbcdefGhijKlmnop ***";
    assert_eq!(
        extended.scrub(marker).expect("a scan"),
        "Authorization: *** ***"
    );
    assert_eq!(
        spans(&parse_json(
            &extended.find_spans_json(marker, true).expect("a scan")
        )),
        vec![(15, 31, "auth".to_owned())]
    );

    let whole_exact = compiled(json!({"rules": [{
        "kind": "builtin", "name": "auth", "builtin": "log:auth_headers_extended",
        "allow_exact": ["AbcdefGhijKlmnop token=SECRETALPHA"]
    }]}));
    assert_eq!(whole_exact.scrub(text).expect("a scan"), text);
    assert!(
        spans(&parse_json(
            &whole_exact.find_spans_json(text, true).expect("a scan")
        ))
        .is_empty()
    );
    let suffix_exact = compiled(json!({"rules": [{
        "kind": "builtin", "name": "auth", "builtin": "log:auth_headers_extended",
        "allow_exact": ["token=SECRETALPHA"]
    }]}));
    assert_eq!(
        suffix_exact.scrub(text).expect("a scan"),
        "Authorization: ***"
    );
    assert_eq!(
        spans(&parse_json(
            &suffix_exact.find_spans_json(text, true).expect("a scan")
        )),
        vec![(15, 49, "auth".to_owned())]
    );

    for (preset, nested_want) in [
        ("log:default", "Authorization: Bearer X-Authorization: ***"),
        ("log:all", "Authorization: Bearer ***"),
    ] {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": "auth", "builtin": preset
        }]}));
        let folded_text =
            "Authorization: Bearer abc\nX-Authorization: CustomSchemeSignature token=secret";
        let folded_want = "Authorization: Bearer ***\nX-Authorization: ***";
        assert_eq!(redactor.scrub(folded_text).expect("a scan"), folded_want);
        assert_eq!(
            redactor
                .scrub_folded(folded_text, Some("renderless"), None, None, &[])
                .expect("a folded scan"),
            folded_want,
            "{preset}"
        );
        assert_eq!(
            redactor
                .scrub_folded(folded_want, Some("renderless"), None, None, &[])
                .expect("a fixed-point folded scan"),
            folded_want,
            "{preset}"
        );
        let nested = "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret";
        assert_eq!(
            redactor.scrub(nested).expect("a scan"),
            nested_want,
            "{preset}"
        );
        assert_eq!(
            redactor
                .scrub_folded(nested, Some("renderless"), None, None, &[])
                .expect("a nested folded scan"),
            nested_want,
            "{preset}"
        );
    }
}

#[test]
fn compiled_log_lanes_report_utf16_spans_for_quoted_strict_lists() {
    let api_key = compiled(json!({"rules": [{
        "kind": "builtin", "name": "cred", "builtin": "log:api_key_headers"
    }]}));
    let strict = compiled(json!({"rules": [{
        "kind": "builtin", "name": "cred", "builtin": "log:auth_headers_strict"
    }]}));
    for (redactor, text, expected, masked) in [
        (
            &api_key,
            "\u{1f510} x-api-key: \"KEY_ONE\", \"KEY_TWO\"",
            "\u{1f510} x-api-key: ***",
            "\"KEY_ONE\", \"KEY_TWO\"",
        ),
        (
            &strict,
            "\u{1f510} Authorization: CustomScheme k1, \"value\"",
            "\u{1f510} Authorization: ***",
            "CustomScheme k1, \"value\"",
        ),
    ] {
        assert_eq!(redactor.scrub(text).expect("a scan"), expected);
        assert_eq!(redactor.scrub(expected).expect("a scan"), expected);
        assert!(redactor.contains(text).expect("a scan"));
        assert!(!redactor.contains(expected).expect("a scan"));
        let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
        assert_eq!(report["text"], expected);
        assert_eq!(report["counts"], json!({"cred": 1}));
        let reported = spans(&report);
        assert_eq!(reported.len(), 1);
        let (start, end, rule) = &reported[0];
        assert_eq!(rule, "cred");
        assert_eq!(js_slice(text, *start, *end), masked);
        assert_eq!(
            spans(&parse_json(
                &redactor.find_spans_json(text, true).expect("a scan")
            )),
            reported
        );
        assert_eq!(
            parse_json(&redactor.matched_labels_json(text).expect("a scan")),
            json!(["cred"])
        );
    }

    let json_text = r#"{"detail": "failed x-api-key: \"KEY_ONE\", \"KEY_TWO\"", "user": "ada"}"#;
    let expected = r#"{"detail": "failed x-api-key: ***", "user": "ada"}"#;
    let out = api_key.scrub(json_text).expect("a scan");
    assert_eq!(out, expected);
    assert_eq!(parse_json(&out), parse_json(expected));
}

#[test]
fn compiled_log_lanes_report_utf16_spans_for_comma_joined_quoted_cookies() {
    let cookie = compiled(json!({"rules": [{
        "kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"
    }]}));
    let text = "\u{1f510} Cookie: theme=\"dark\", session=SECRETVALUE";
    let expected = "\u{1f510} Cookie: ***";
    assert_eq!(cookie.scrub(text).expect("a scan"), expected);
    assert_eq!(cookie.scrub(expected).expect("a scan"), expected);
    assert!(cookie.contains(text).expect("a scan"));
    assert!(!cookie.contains(expected).expect("a scan"));
    let report = parse_json(&cookie.scrub_report_json(text).expect("a report"));
    assert_eq!(report["text"], expected);
    assert_eq!(report["counts"], json!({"cookie": 1}));
    let reported = spans(&report);
    assert_eq!(reported.len(), 1);
    let (start, end, rule) = &reported[0];
    assert_eq!(rule, "cookie");
    assert_eq!(
        js_slice(text, *start, *end),
        "theme=\"dark\", session=SECRETVALUE"
    );
    assert_eq!(
        spans(&parse_json(
            &cookie.find_spans_json(text, true).expect("a scan")
        )),
        reported
    );
    assert_eq!(
        parse_json(&cookie.matched_labels_json(text).expect("a scan")),
        json!(["cookie"])
    );

    for (text, expected) in [
        ("Cookie: theme=\"dark\", status=500", "Cookie: ***"),
        (
            "Cookie: theme=\"dark\", \"user\": \"ada\"",
            "Cookie: ***, \"user\": \"ada\"",
        ),
        (
            "\u{1f510} Cookie: theme=\"dark\"\r\nHost: example.com",
            "\u{1f510} Cookie: ***\r\nHost: example.com",
        ),
    ] {
        let out = cookie.scrub(text).expect("a scan");
        assert_eq!(out, expected, "{text:?}");
        assert_eq!(cookie.scrub(&out).expect("a scan"), out, "{text:?}");
        assert!(!out.contains("SECRET"), "{text:?}");
    }
    let json_text = r#"{"msg": "hdr Cookie: theme='dark', session=SECRET", "user": "ada"}"#;
    let json_expected = r#"{"msg": "hdr Cookie: ***", "user": "ada"}"#;
    let json_out = cookie.scrub(json_text).expect("a scan");
    assert_eq!(json_out, json_expected);
    assert_eq!(parse_json(&json_out), parse_json(json_expected));
    assert_eq!(
        cookie
            .scrub("{'msg': 'hdr Cookie: theme=\"dark\", session=SECRET', 'user': 'ada'}")
            .expect("a scan"),
        "{'msg': 'hdr Cookie: ***', 'user': 'ada'}"
    );
}

#[test]
fn compiled_log_serialized_header_arrays_report_utf16_spans() {
    let lanes: [(&str, &str, &str, &str, &[&str]); 5] = [
        (
            "log:cookie_headers",
            "\u{1f510} {\"set-cookie\": [\"session=SECRET; Path=/\"], \"user\": \"ada\"}",
            "\u{1f510} {\"set-cookie\": [\"***\"], \"user\": \"ada\"}",
            "cookie",
            &["session=SECRET; Path=/"],
        ),
        (
            "log:api_key_headers",
            "\u{1f510} {\"x-api-key\": [\"\u{1f600}SECRET1\", \"\u{e9}SECRET2\"], \"user\": \"ada\"}",
            "\u{1f510} {\"x-api-key\": [\"***\", \"***\"], \"user\": \"ada\"}",
            "keys",
            &["\u{1f600}SECRET1", "\u{e9}SECRET2"],
        ),
        (
            "log:auth_headers",
            "\u{1f510} {\"authorization\": [\"Bearer A\", \"Bearer B\"], \"user\": \"ada\"}",
            "\u{1f510} {\"authorization\": [\"Bearer ***\", \"Bearer ***\"], \"user\": \"ada\"}",
            "auth",
            &["A", "B"],
        ),
        (
            "log:auth_headers_extended",
            "\u{1f510} {\"authorization\": [\"DPoP t1\", \"prose\"], \"user\": \"ada\"}",
            "\u{1f510} {\"authorization\": [\"DPoP ***\", \"prose\"], \"user\": \"ada\"}",
            "auth",
            &["t1"],
        ),
        (
            "log:auth_headers_strict",
            "\u{1f510} {\"authorization\": [\"Bearer t1\", \"Custom t2\"], \"user\": \"ada\"}",
            "\u{1f510} {\"authorization\": [\"Bearer ***\", \"***\"], \"user\": \"ada\"}",
            "auth",
            &["t1", "Custom t2"],
        ),
    ];
    for (spec, text, expected, name, slices) in lanes {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": name, "builtin": spec, "label": name
        }]}));
        assert_eq!(redactor.scrub(text).expect("a scan"), expected, "{spec}");
        assert_eq!(
            redactor.scrub(expected).expect("a scan"),
            expected,
            "{spec}"
        );
        assert!(redactor.contains(text).expect("a scan"), "{spec}");
        assert!(!redactor.contains(expected).expect("a scan"), "{spec}");
        let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
        assert_eq!(report["text"], expected, "{spec}");
        let counts = report["counts"].as_object().expect("counts object");
        assert_eq!(counts.len(), 1, "{spec}");
        assert_eq!(report["counts"][name], json!(slices.len()), "{spec}");
        let reported = spans(&report);
        let recovered: Vec<String> = reported
            .iter()
            .map(|(start, end, _)| js_slice(text, *start, *end))
            .collect();
        assert_eq!(recovered, slices, "{spec}");
        assert_eq!(
            spans(&parse_json(
                &redactor.find_spans_json(text, true).expect("a scan")
            )),
            reported,
            "{spec}"
        );
        assert_eq!(
            parse_json(&redactor.matched_labels_json(text).expect("a scan")),
            json!([name]),
            "{spec}"
        );
        // The masked JSON record still parses after the astral prefix.
        let stripped = expected
            .strip_prefix("\u{1f510} ")
            .expect("the astral prefix");
        assert!(parse_json(stripped).is_object(), "{spec}");
    }

    // Per-element allowlists and reports: each element is its own candidate.
    let allowed = compiled(json!({"rules": [{
        "kind": "builtin", "name": "keys", "builtin": "log:api_key_headers",
        "allow_prefixes": ["public-"], "allow_exact": ["also-ok"]
    }]}));
    let allowed_text = r#"{"x-api-key": ["public-a", "secret-1", "also-ok"], "user": "ada"}"#;
    let allowed_expected = r#"{"x-api-key": ["public-a", "***", "also-ok"], "user": "ada"}"#;
    assert_eq!(
        allowed.scrub(allowed_text).expect("a scan"),
        allowed_expected
    );
    let allowed_report = parse_json(&allowed.scrub_report_json(allowed_text).expect("a report"));
    assert_eq!(allowed_report["text"], allowed_expected);
    assert_eq!(allowed_report["counts"], json!({"keys": 1}));
    let allowed_spans = spans(&allowed_report);
    assert_eq!(allowed_spans.len(), 1);
    assert_eq!(
        js_slice(allowed_text, allowed_spans[0].0, allowed_spans[0].1),
        "secret-1"
    );
    assert_eq!(
        allowed.scrub(allowed_expected).expect("a scan"),
        allowed_expected
    );

    // A token replacement digests each changed element independently, and
    // literal/template replacements apply per element too.
    let tokenized = compiled(json!({"rules": [{
        "kind": "builtin", "name": "keys", "builtin": "log:api_key_headers",
        "replace": {"mode": "token", "prefix": "tok"}
    }]}));
    let token_text = r#"{"x-api-key": ["SECRETALPHA", "SECRETBETA"], "user": "ada"}"#;
    let tokenized_out = tokenized.scrub(token_text).expect("a scan");
    let token_values = parse_json(&tokenized_out)["x-api-key"]
        .as_array()
        .expect("the element array")
        .clone();
    assert_eq!(token_values.len(), 2);
    assert_ne!(token_values[0], token_values[1]);
    for value in &token_values {
        assert!(value.as_str().expect("a string").starts_with("tok~"));
    }
    assert!(!tokenized_out.contains("SECRETALPHA"));
    assert!(!tokenized_out.contains("SECRETBETA"));
    for (replace, expected_value) in [
        (json!("<redacted>"), "<redacted>"),
        (
            json!({"mode": "template", "template": "<{rule}>"}),
            "<keys>",
        ),
    ] {
        let redactor = compiled(json!({"rules": [{
            "kind": "builtin", "name": "keys", "builtin": "log:api_key_headers",
            "replace": replace
        }]}));
        let out = redactor.scrub(token_text).expect("a scan");
        assert_eq!(
            parse_json(&out),
            json!({"x-api-key": [expected_value, expected_value], "user": "ada"})
        );
    }

    // `maxSpans` charges one edit per changed element: one element fits, a
    // second refuses the whole scan instead of truncating it.
    let tight = compiled(json!({
        "rules": [{"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers"}],
        "max_spans": 1
    }));
    assert_eq!(
        tight
            .scrub("{\"x-api-key\": [\"secret-1\"], \"user\": \"ada\"}")
            .expect("one element fits"),
        "{\"x-api-key\": [\"***\"], \"user\": \"ada\"}"
    );
    let two = "{\"x-api-key\": [\"secret-1\", \"secret-2\"], \"user\": \"ada\"}";
    assert_err(tight.scrub(two), ErrorCode::SpanLimitExceeded);
    assert_err(tight.scrub_report_json(two), ErrorCode::SpanLimitExceeded);
    assert_err(
        tight.find_spans_json(two, true),
        ErrorCode::SpanLimitExceeded,
    );

    // The whole-log preset and a reversed multi-stage composition agree with
    // the individual lanes on a record carrying all three behavior families.
    let combined = "\u{1f510} {\"authorization\": [\"Bearer SECRETALPHA\", \"Custom SECRETBETA\"], \"x-api-key\": [\"SECRETGAMMA\"], \"set-cookie\": [\"session=SECRETDELTA; Path=/\"], \"user\": \"ada\"}";
    let combined_expected = "\u{1f510} {\"authorization\": [\"Bearer ***\", \"***\"], \"x-api-key\": [\"***\"], \"set-cookie\": [\"***\"], \"user\": \"ada\"}";
    let all =
        compiled(json!({"rules": [{"kind": "builtin", "name": "all", "builtin": "log:all"}]}));
    let reversed = compiled(json!({"rules": [
        {"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers", "stage": 3},
        {"kind": "builtin", "name": "keys", "builtin": "log:api_key_headers", "stage": 2},
        {"kind": "builtin", "name": "strict", "builtin": "log:auth_headers_strict", "stage": 1},
        {"kind": "builtin", "name": "auth", "builtin": "log:auth_headers", "stage": 0}
    ]}));
    for redactor in [&all, &reversed] {
        let out = redactor.scrub(combined).expect("a scan");
        assert_eq!(out, combined_expected);
        for secret in ["SECRETALPHA", "SECRETBETA", "SECRETGAMMA", "SECRETDELTA"] {
            assert!(!out.contains(secret));
        }
        assert_eq!(
            redactor.scrub(combined_expected).expect("a scan"),
            combined_expected
        );
        assert!(
            spans(&parse_json(
                &redactor
                    .find_spans_json(combined_expected, true)
                    .expect("a scan")
            ))
            .is_empty()
        );
    }
}

#[test]
fn kv_explicit_empty_name_lists_do_not_become_defaults() {
    let text = "/token=abc";
    let rule = |anchors: Value| {
        json!({
            "kind": "kv", "name": "token", "keys": ["token"],
            "anchors": anchors, "quote_modes": ["unquoted"]
        })
    };

    let defaulted = compiled(json!({"rules": [{
        "kind": "kv", "name": "token", "keys": ["token"],
        "quote_modes": ["unquoted"]
    }]}));
    assert_eq!(defaulted.scrub(text).expect("a scan"), text);
    for anchors in [json!([]), json!(null)] {
        let redactor = compiled(json!({"rules": [rule(anchors)]}));
        assert_eq!(
            redactor.scrub(text).expect("a scan"),
            "/token=***",
            "an explicitly empty/null anchor list accepts any anchor"
        );
    }

    for quote_modes in [json!([]), json!(null)] {
        let spec = rule_spec(json!({
            "kind": "kv", "name": "token", "keys": ["token"],
            "quote_modes": quote_modes
        }));
        assert_err(Redactor::from_json(&spec), ErrorCode::InvalidSpec);
    }
}

// --- replacement policy ---------------------------------------------------

#[test]
fn default_replace_is_inherited_and_a_rule_replace_overrides_it() {
    let inheriting = compiled(json!({
        "rules": [
            {
                "kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
                "replace": null, "label": null, "validator": null
            }
        ],
        "default_replace": "<redacted>"
    }));
    assert_eq!(
        inheriting.scrub("sk-abc12345").expect("a scan"),
        "<redacted>"
    );

    let overriding = compiled(json!({
        "rules": [
            {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4},
            {
                "kind": "prefix",
                "name": "templated",
                "prefixes": ["tk-"],
                "min_tail": 4,
                "label": "AWS",
                "replace": {"mode": "template", "template": "<{rule}:{label}>"}
            },
            {
                "kind": "prefix",
                "name": "dropped",
                "prefixes": ["dp-"],
                "min_tail": 4,
                "replace": {"mode": "drop"}
            },
            {
                "kind": "prefix",
                "name": "literal",
                "prefixes": ["lt-"],
                "min_tail": 4,
                "replace": "gone"
            }
        ],
        "default_replace": {"mode": "literal", "value": "***"}
    }));
    assert_eq!(overriding.scrub("sk-abc12345").expect("a scan"), "***");
    assert_eq!(
        overriding.scrub("tk-abc12345").expect("a scan"),
        "<templated:AWS>"
    );
    assert_eq!(overriding.scrub("dp-abc12345").expect("a scan"), "");
    assert_eq!(overriding.scrub("lt-abc12345").expect("a scan"), "gone");

    let masked = compiled(json!({
        "rules": [{
            "kind": "kv",
            "name": "pw",
            "keys": ["password"],
            "replace": {"mode": "mask_capture", "mask": "[x]"}
        }]
    }));
    assert_eq!(
        masked.scrub("?password=hunter2").expect("a scan"),
        "?password=[x]"
    );
}

#[test]
fn token_replacement_salts_the_digest_and_keeps_its_prefix() {
    let spec = |salt: Option<&str>| {
        json!({
            "rules": [{
                "kind": "prefix",
                "name": "sk",
                "prefixes": ["sk-"],
                "min_tail": 4,
                "replace": {"mode": "token", "prefix": "sk"}
            }],
            "salt": salt
        })
    };
    let token_of = |output: String| {
        output
            .strip_prefix("sk~")
            .expect("the token keeps its configured prefix")
            .to_owned()
    };
    let default = token_of(compiled(spec(None)).scrub("sk-abc12345").expect("a scan"));
    assert_eq!(default.len(), 12);
    assert!(default.bytes().all(|byte| byte.is_ascii_hexdigit()));
    let salted = token_of(
        compiled(spec(Some("deployment")))
            .scrub("sk-abc12345")
            .expect("a scan"),
    );
    let unsalted = token_of(
        compiled(spec(Some("")))
            .scrub("sk-abc12345")
            .expect("a scan"),
    );
    assert_ne!(default, salted, "the salt is the digest's domain tag");
    assert_ne!(salted, unsalted);
}

#[test]
fn priority_and_stage_choose_the_winner_and_the_scan_order() {
    let overlapping = compiled(json!({"rules": [
        {
            "kind": "segment",
            "name": "outer",
            "priority": 10,
            "segments": [{"kind": "literal", "value": "abcdefghij"}],
            "left_boundary": "none",
            "right_boundary": "none",
            "replace": {"mode": "literal", "value": "<A>"}
        },
        {
            "kind": "segment",
            "name": "inner",
            "segments": [{"kind": "literal", "value": "fghijklmno"}],
            "left_boundary": "none",
            "right_boundary": "none",
            "replace": {"mode": "literal", "value": "<B>"}
        }
    ]}));
    let text = "abcdefghijklmno!";
    assert_eq!(overlapping.scrub(text).expect("a scan"), "<A>!");
    let report = parse_json(&overlapping.scrub_report_json(text).expect("a report"));
    assert_eq!(report["counts"], json!({"outer": 1}));
    assert_eq!(spans(&report), vec![(0, 15, "outer".to_owned())]);

    let staged = compiled(json!({"rules": [
        {
            "kind": "prefix", "name": "first", "prefixes": ["aaa"], "min_tail": 1,
            "tail_charset": {"chars": "xyz"}, "left_boundary": "none",
            "replace": "<one>", "stage": 0
        },
        {
            "kind": "segment", "name": "second",
            "segments": [{"kind": "literal", "value": "<one>"}],
            "left_boundary": "none", "right_boundary": "none",
            "replace": "<two>", "stage": 1
        },
        {
            "kind": "segment", "name": "third",
            "segments": [{"kind": "literal", "value": "<two>"}],
            "left_boundary": "none", "right_boundary": "none",
            "replace": "<three>", "stage": 2
        },
        {
            "kind": "segment", "name": "fourth",
            "segments": [{"kind": "literal", "value": "<three>"}],
            "left_boundary": "none", "right_boundary": "none",
            "replace": "<four>", "stage": 3
        }
    ]}));
    assert_eq!(staged.scrub("aaaxyz").expect("a scan"), "<four>");
}

#[test]
fn a_phone_stage_leaves_a_bearer_token_whole_for_the_bearer_rule() {
    // Stage 0's `pii:contact_phone` must not fire on a credential's bare
    // digit run (no separator between digits), or its `***` literal would
    // break the b64token run stage 1's `log:bare_bearer` needs to see and
    // the tail would leak.
    let redactor = compiled(json!({"rules": [
        {"kind": "builtin", "name": "phone", "builtin": "pii:contact_phone", "stage": 0},
        {"kind": "builtin", "name": "bearer", "builtin": "log:bare_bearer", "stage": 1}
    ]}));
    let text = "Bearer opaque-token-1234567890abcdef";
    assert_eq!(redactor.scrub(text).expect("a scan"), "Bearer ***");
    let report = parse_json(&redactor.find_spans_json(text, true).expect("a scan"));
    assert_eq!(spans(&report), vec![(7, 36, "bearer".to_owned())]);
}

#[test]
fn credential_same_or_earlier_stage_protects_plus_led_phone_tokens() {
    // `+` is a valid b64token character and anchors `pii:contact_phone`'s
    // international matcher. Placing credential rules in the same stage as,
    // or earlier than, `pii:contact_phone` masks the whole credential rather
    // than splitting it and leaving a trailing suffix unredacted.
    let text = "Bearer abc+4155552671xyz";
    for cred_builtin in ["log:bare_bearer", "log:auth_headers"] {
        for (cred_stage, phone_stage) in [(0, 0), (0, 1)] {
            let redactor = compiled(json!({"rules": [
                {"kind": "builtin", "name": "cred", "builtin": cred_builtin, "stage": cred_stage},
                {"kind": "builtin", "name": "phone", "builtin": "pii:contact_phone", "stage": phone_stage}
            ]}));
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                "Bearer ***",
                "{cred_builtin} stage {cred_stage} / phone stage {phone_stage}"
            );
            let report = parse_json(&redactor.find_spans_json(text, true).expect("a scan"));
            assert_eq!(spans(&report), vec![(7, 24, "cred".to_owned())]);
        }
    }
}

#[test]
fn an_extended_auth_header_stage_protects_plus_led_phone_tokens() {
    // The extended lane only frames a header name, so its staged pairing is
    // pinned on header-framed credentials: `+` is a valid value byte and
    // anchors `pii:contact_phone`'s international matcher, so the credential
    // rule must run in the same stage as, or earlier than, the phone rule.
    for (text, value_start) in [
        ("Proxy-Authorization: Bearer abc+4155552671xyz", 28),
        ("Authorization: ApiKey abc+4155552671xyz", 22),
        ("proxy_authorization: Token abc+4155552671xyz", 27),
    ] {
        for (cred_stage, phone_stage) in [(0, 0), (0, 1)] {
            let redactor = compiled(json!({"rules": [
                {"kind": "builtin", "name": "cred", "builtin": "log:auth_headers_extended", "stage": cred_stage},
                {"kind": "builtin", "name": "phone", "builtin": "pii:contact_phone", "stage": phone_stage}
            ]}));
            let expected = format!("{}***", &text[..value_start]);
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                expected,
                "{text:?} stage {cred_stage} / phone stage {phone_stage}"
            );
            let report = parse_json(&redactor.find_spans_json(text, true).expect("a scan"));
            assert_eq!(
                spans(&report),
                vec![(value_start, text.len(), "cred".to_owned())],
                "{text:?} stage {cred_stage} / phone stage {phone_stage}"
            );
        }
    }
}

#[test]
fn an_extended_auth_header_stage_protects_schemeless_opaque_tokens_with_phone_runs() {
    // Running `pii:contact_phone` in an earlier stage breaks
    // `log:auth_headers_extended`'s scheme-less opaque-token recognition and
    // leaves the credential body exposed; placing `log:auth_headers_extended`
    // in the same or an earlier stage masks the whole credential.
    for (text, value_start, phone_first_expected) in [
        (
            "authorization=abcdefghijkl+4155552671",
            14,
            "authorization=abcdefghijkl***",
        ),
        (
            "Authorization: opaque-token-415-555-2671abcdef",
            15,
            "Authorization: opaque-token***abcdef",
        ),
    ] {
        let phone_first = compiled(json!({"rules": [
            {"kind": "builtin", "name": "phone", "builtin": "pii:contact_phone", "stage": 0},
            {"kind": "builtin", "name": "cred", "builtin": "log:auth_headers_extended", "stage": 1}
        ]}));
        assert_eq!(
            phone_first.scrub(text).expect("a scan"),
            phone_first_expected,
            "{text:?} phone-first"
        );

        for (cred_stage, phone_stage) in [(0, 0), (0, 1)] {
            let redactor = compiled(json!({"rules": [
                {"kind": "builtin", "name": "cred", "builtin": "log:auth_headers_extended", "stage": cred_stage},
                {"kind": "builtin", "name": "phone", "builtin": "pii:contact_phone", "stage": phone_stage}
            ]}));
            let expected = format!("{}***", &text[..value_start]);
            assert_eq!(
                redactor.scrub(text).expect("a scan"),
                expected,
                "{text:?} stage {cred_stage} / phone stage {phone_stage}"
            );
            let report = parse_json(&redactor.find_spans_json(text, true).expect("a scan"));
            assert_eq!(
                spans(&report),
                vec![(value_start, text.len(), "cred".to_owned())],
                "{text:?} stage {cred_stage} / phone stage {phone_stage}"
            );
        }
    }
}

#[test]
fn staged_auth_header_lanes_resolve_one_credential_per_stage() {
    let strict = compiled(json!({"rules": [
        {"kind": "builtin", "name": "narrow", "builtin": "log:auth_headers_strict"}
    ]}));
    let staged = compiled(json!({"rules": [
        {"kind": "builtin", "name": "wide", "builtin": "log:auth_headers_extended", "stage": 0},
        {"kind": "builtin", "name": "narrow", "builtin": "log:auth_headers_strict", "stage": 1}
    ]}));

    // Both lanes resolve one RFC 9110 credential, so diagnostic prose after a
    // nested scheme stays visible in one shot and when the lanes are staged.
    let prose = "Authorization: Bearer super-secret-jwt db connection dropped";
    for redactor in [&strict, &staged] {
        assert_eq!(
            redactor.scrub(prose).expect("a scan"),
            "Authorization: Bearer *** db connection dropped"
        );
    }

    // A nested known scheme is where the lanes part. The strict lane alone
    // fails the whole value closed, while the extended stage masks the inner
    // scheme token first, so the strict stage sees an already-masked credential
    // and preserves whatever follows it.
    for (text, one_shot, staged_output) in [
        (
            "Authorization: Bearer Token status=500",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** status=500",
        ),
        (
            "Authorization: Bearer Token mac=secret",
            "Authorization: Bearer ***",
            "Authorization: Bearer *** mac=secret",
        ),
        (
            "Authorization: Bearer Token Bearer: abcdef",
            "Authorization: Bearer *** abcdef",
            "Authorization: Bearer *** Bearer: abcdef",
        ),
    ] {
        assert_eq!(strict.scrub(text).expect("a scan"), one_shot, "{text}");
        assert_eq!(
            staged.scrub(text).expect("a scan"),
            staged_output,
            "{text} staged"
        );
        // The extended stage owns the nested scheme token and the strict stage
        // has nothing left to report, so the staged report is the wider span.
        assert_eq!(
            spans(&parse_json(
                &staged.find_spans_json(text, true).expect("a scan")
            )),
            vec![(22, 27, "wide".to_owned())],
            "{text} staged spans"
        );
    }

    // An allowlisted credential survives whole. The astral prefix makes the
    // reported span differ between UTF-8 bytes and UTF-16 code units, so the
    // slice back out of the input proves the unit rather than agreeing by
    // accident on ASCII.
    let allowlisted = compiled(json!({"rules": [
        {"kind": "builtin", "name": "narrow", "builtin": "log:auth_headers_strict",
         "allow_exact": ["public_tok"]}
    ]}));
    let spared = "Authorization: Bearer public_tok db prose";
    assert_eq!(allowlisted.scrub(spared).expect("a scan"), spared);
    assert!(
        spans(&parse_json(
            &allowlisted.find_spans_json(spared, true).expect("a scan")
        ))
        .is_empty(),
        "the allowlisted credential reports no span"
    );

    let text = "\u{1f510} Authorization: Bearer public_tok db prose\n\
                Authorization: Bearer private_tok db prose";
    assert_eq!(
        allowlisted.scrub(text).expect("a scan"),
        "\u{1f510} Authorization: Bearer public_tok db prose\n\
         Authorization: Bearer *** db prose"
    );
    let reported = spans(&parse_json(
        &allowlisted.find_spans_json(text, true).expect("a scan"),
    ));
    assert_eq!(reported, vec![(67, 78, "narrow".to_owned())]);
    assert_eq!(js_slice(text, reported[0].0, reported[0].1), "private_tok");
}

#[test]
fn allow_lists_and_validators_filter_candidates_before_redaction() {
    let text = "sk-abc12345";
    let eventually_allowed = |key: &str, value: &str| {
        compiled(json!({"rules": [{
            "kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
            key: [value]
        }]}))
    };
    assert_eq!(
        eventually_allowed("allow_exact", text)
            .scrub(text)
            .expect("a scan"),
        text
    );
    assert_eq!(
        eventually_allowed("allow_prefixes", "sk-abc")
            .scrub(text)
            .expect("a scan"),
        text
    );
    assert_eq!(
        eventually_allowed("allow_exact", text)
            .scrub("sk-def67890")
            .expect("a scan"),
        "***"
    );

    let validated = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "id",
        "prefixes": ["id-"],
        "min_tail": 4,
        "tail_charset": "token_dot",
        "validator": "has_digit"
    }]}));
    assert_eq!(validated.scrub("id-ab12").expect("a scan"), "***");
    assert_eq!(validated.scrub("id-abcd").expect("a scan"), "id-abcd");
}

// --- the scan methods -----------------------------------------------------

#[test]
fn spans_resolve_overlaps_or_report_every_candidate() {
    let redactor = compiled(json!({"rules": [
        {
            "kind": "segment", "name": "abc",
            "segments": [{"kind": "literal", "value": "abcdefghij"}],
            "left_boundary": "none", "right_boundary": "none"
        },
        {
            "kind": "segment", "name": "bcd",
            "segments": [{"kind": "literal", "value": "fghijklmno"}],
            "left_boundary": "none", "right_boundary": "none"
        }
    ]}));
    let text = "abcdefghijklmno";
    let resolved = parse_json(&redactor.find_spans_json(text, true).expect("a scan"));
    assert_eq!(spans(&resolved), vec![(0, 15, "abc".to_owned())]);
    let raw = parse_json(&redactor.find_spans_json(text, false).expect("a scan"));
    assert_eq!(
        spans(&raw),
        vec![(0, 10, "abc".to_owned()), (5, 15, "bcd".to_owned())],
        "unresolved spans keep the partial overlap"
    );
}

#[test]
fn same_value_context_alternatives_preserve_frames_with_utf16_spans() {
    let array_context = |name: &str, priority: u8, peel: bool| {
        let mut segments = vec![
            json!({"kind": "literal", "value": " [\""}),
            json!({
                "kind": "repeat",
                "item": {
                    "kind": "run",
                    "charset": {"chars": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=;/ _.-"},
                    "min": 1,
                    "maximal": true
                },
                "min": 1,
                "max": 16,
                "sep": "\", \""
            }),
            json!({"kind": "literal", "value": "\"]"}),
        ];
        if peel {
            segments.push(json!({
                "kind": "run", "charset": "non_ws_delim", "min": 1, "max": 1
            }));
        }
        json!({
            "kind": "context",
            "name": name,
            "priority": priority,
            "phrases": ["set-cookie\"", "x-api-key\""],
            "value_segments": segments,
            "sep_chars": ":",
            "max_sep_bytes": 1,
            "left_boundary": "word",
            "right_boundary": "word",
            "redact_target": "value",
            "replace": {"mode": "literal", "value": " \"***\""}
        })
    };
    let redactor = compiled(json!({"rules": [
        array_context("full_array", 4, false),
        array_context("prefix_peel", 3, true)
    ]}));

    let text = "\u{1f510} {\"set-cookie\": [\"session=abc; Path=/\"]}";
    let expected = "\u{1f510} {\"set-cookie\": \"***\"}";
    assert_eq!(redactor.scrub(text).expect("a scan"), expected);
    let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
    assert_eq!(report["text"], expected);
    assert_eq!(report["counts"], json!({"full_array": 1}));
    assert_eq!(spans(&report), vec![(5, 41, "full_array".to_owned())]);
    assert_eq!(report["spans"][0]["label"], "full_array");
    assert_eq!(
        js_slice(text, 5, 41),
        "set-cookie\": [\"session=abc; Path=/\"]"
    );
    assert_eq!(
        spans(&parse_json(
            &redactor.find_spans_json(text, true).expect("a scan")
        )),
        vec![(5, 41, "full_array".to_owned())]
    );

    // The folded lane maps the invisible scalar gap and the astral prefix back
    // into caller UTF-16 coordinates.
    let invisible = "\u{1f510} {\"\u{200b}set-cookie\": [\"session=abc; Path=/\"]}";
    let expected_invisible = "\u{1f510} {\"\u{200b}set-cookie\": \"***\"}";
    assert_eq!(
        redactor.scrub(invisible).expect("a scan"),
        expected_invisible
    );
    assert_eq!(
        redactor
            .scrub_folded(invisible, Some("ascii_printable"), None, None, &[])
            .expect("a folded scan"),
        expected_invisible
    );
    assert!(
        redactor
            .contains_folded(invisible, Some("ascii_printable"), None, None, &[])
            .expect("a folded scan")
    );
    let folded = parse_json(
        &redactor
            .find_spans_folded_json(invisible, Some("ascii_printable"), None, None, true, &[])
            .expect("a folded scan"),
    );
    assert_eq!(spans(&folded), vec![(5, 42, "full_array".to_owned())]);
    assert_eq!(
        js_slice(invisible, 5, 42),
        "\u{200b}set-cookie\": [\"session=abc; Path=/\"]"
    );
}

#[test]
fn contains_answers_the_fire_predicate() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    ]}));
    assert!(redactor.contains("x sk-abc12345 y").expect("a scan"));
    assert!(!redactor.contains("x y").expect("a scan"));
}

#[test]
fn matched_labels_classifies_what_fired_as_a_json_string_array() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
         "label": "credential"},
        {"kind": "kv", "name": "password", "keys": ["password"], "label": "credential"},
        {"kind": "builtin", "name": "jwt", "builtin": "log:jwt_tokens", "label": "token"}
    ]}));
    let labels =
        |text: &str| -> Value { parse_json(&redactor.matched_labels_json(text).expect("a scan")) };
    // Two rules share one label, so the classification names it once.
    assert_eq!(
        labels("account=sk-abc12345&password=hunter2"),
        json!(["credential"])
    );
    assert_eq!(labels("x y"), json!([]));
    // The label set is the unresolved scan's labels, so a partial overlap names
    // both rules even where the resolved report keeps one span.
    let overlap = compiled(json!({"rules": [
        {"kind": "segment", "name": "abc", "segments": [{"kind": "literal", "value": "abcdefghij"}],
         "left_boundary": "none", "right_boundary": "none", "label": "outer"},
        {"kind": "segment", "name": "bcd", "segments": [{"kind": "literal", "value": "fghijklmno"}],
         "left_boundary": "none", "right_boundary": "none", "label": "inner"}
    ]}));
    assert_eq!(
        parse_json(
            &overlap
                .matched_labels_json("abcdefghijklmno")
                .expect("a scan")
        ),
        json!(["inner", "outer"])
    );
    assert_eq!(
        spans(&parse_json(
            &overlap
                .find_spans_json("abcdefghijklmno", true)
                .expect("a scan")
        ))
        .len(),
        1,
        "the resolved report keeps one span"
    );
}

#[test]
fn matched_labels_folded_classifies_both_lanes() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "cennan", "prefixes": ["w-"], "min_tail": 32,
         "tail_charset": "token_dot"}
    ]}));
    let evasion = format!("w-\u{200b}{}", "a".repeat(32));
    assert_eq!(
        parse_json(&redactor.matched_labels_json(&evasion).expect("a scan")),
        json!([]),
        "the raw bytes do not match the grammar"
    );
    assert_eq!(
        parse_json(
            &redactor
                .matched_labels_folded_json(&evasion, Some("ascii_printable"), None, None, &[])
                .expect("a scan")
        ),
        json!(["cennan"])
    );
    // An incoherent fold option refuses rather than answering an empty set.
    assert_err(
        redactor.matched_labels_folded_json(&evasion, Some("minimal"), Some(true), None, &[]),
        ErrorCode::InvalidArgument,
    );
}

#[test]
fn report_and_span_offsets_are_utf16_code_units() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
         "label": "credential"}
    ]}));

    for prefix in ["", "é ", "日本語 ", "🔐 ", "🔐é "] {
        let text = format!("{prefix}sk-abc12345 tail");
        let report = parse_json(&redactor.scrub_report_json(&text).expect("a report"));
        assert_eq!(
            report["text"],
            redactor.scrub(&text).expect("the same scan"),
            "{prefix:?}"
        );
        let reported = spans(&report);
        assert_eq!(reported.len(), 1);
        let (start, end, rule) = &reported[0];
        assert_eq!(rule, "sk");
        assert_eq!(js_slice(&text, *start, *end), "sk-abc12345", "{prefix:?}");
        assert_eq!(report["spans"][0]["label"], "credential");
        assert_eq!(report["counts"], json!({"sk": 1}));

        let found = parse_json(&redactor.find_spans_json(&text, true).expect("a scan"));
        assert_eq!(spans(&found), reported);
    }
}

// --- folded scans ---------------------------------------------------------

#[test]
fn scrub_folded_detects_through_invisibles_and_splices_the_original() {
    let redactor = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "sk",
        "prefixes": ["sk-"],
        "min_tail": 4,
        "tail_charset": "token_dot"
    }]}));
    let evasive = "x sk-ab\u{200B}c12345 y";
    assert_eq!(redactor.scrub(evasive).expect("a scan"), evasive);
    assert_eq!(
        redactor
            .scrub_folded(evasive, Some("minimal"), None, None, &[])
            .expect("a folded scan"),
        "x *** y"
    );
    assert_eq!(
        redactor
            .scrub_folded(evasive, None, None, None, &[])
            .expect("the default mode"),
        "x *** y"
    );
    assert_eq!(
        redactor
            .scrub_folded("plain text", Some("ascii_printable"), None, None, &[])
            .expect("an identity fold"),
        "plain text"
    );
}

#[test]
fn scrub_folded_covers_non_ascii_fragments_at_credential_boundaries() {
    let redactor = compiled(json!({"rules": [{
        "kind": "context",
        "name": "bare_auth",
        "phrases": ["bearer"],
        "value_segments": [{"kind": "run", "charset": "non_ws_delim", "min": 16}],
        "sep_chars": " \t",
        "validator": "has_digit"
    }]}));

    for value in ["tok1234567890abcdefé", "étok1234567890abcdef"] {
        let text = format!("Bearer {value}");
        assert_eq!(redactor.scrub(&text).expect("a plain scan"), "Bearer ***");
        assert_eq!(
            redactor
                .scrub_folded(&text, Some("ascii_printable"), None, None, &[])
                .expect("a folded scan"),
            "Bearer ***",
            "the lossy fold left a fragment of {value:?}"
        );
    }
}

#[test]
fn folded_scans_are_monotonic_over_the_raw_scan() {
    // Folding drops whitespace and invisibles, so it can destroy the token
    // boundary the raw scan relied on. Detection must still see the raw match:
    // what `scrub` redacts, `scrub_folded` redacts too.
    let redactor = compiled(json!({"rules": [{
        "kind": "builtin", "name": "jwt", "builtin": "log:jwt_tokens"
    }]}));
    let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.{}", "A".repeat(43));
    for (text, expected) in [
        (format!("x\t{jwt}"), "x\t***"),
        (format!("x\u{200B}{jwt}"), "x\u{200B}***"),
    ] {
        assert_eq!(redactor.scrub(&text).expect("a plain scan"), expected);
        for mode in ["renderless", "ascii_printable"] {
            assert!(
                redactor
                    .contains_folded(&text, Some(mode), None, None, &[])
                    .expect("a folded scan"),
                "contains_folded missed a raw match under {mode}"
            );
            assert_eq!(
                redactor
                    .scrub_folded(&text, Some(mode), None, None, &[])
                    .expect("a folded scan"),
                expected,
                "scrub_folded missed a raw match under {mode}"
            );
        }
    }
}

#[test]
fn scrub_folded_detects_nfkc_lookalikes_and_folds_the_ideographic_full_stop() {
    let redactor = compiled(json!({"rules": [{
        "kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
        "tail_charset": "token_dot", "replace": {"mode": "drop"}
    }]}));
    // A fullwidth hyphen folds to the ASCII byte the rule's prefix scans for.
    assert_eq!(
        redactor
            .scrub_folded(
                "sk\u{FF0D}abc12345",
                Some("nfkc_invisible"),
                None,
                None,
                &[]
            )
            .expect("a folded scan"),
        ""
    );
    assert_eq!(
        redactor.scrub("sk\u{FF0D}abc12345").expect("a plain scan"),
        "sk\u{FF0D}abc12345",
        "the raw lookalike does not match"
    );
    // Only the renderless rule set folds the Turkish dotted I to ASCII `i`.
    assert_eq!(
        redactor
            .scrub_folded("sk-İbc12345", Some("nfkc_renderless"), None, None, &[])
            .expect("a folded scan"),
        ""
    );
    assert_eq!(
        redactor
            .scrub_folded("sk-İbc12345", Some("nfkc_invisible"), None, None, &[])
            .expect("a folded scan"),
        "sk-İbc12345",
        "nfkc_invisible keeps the Turkish dotted I, so the tail never reaches the rule"
    );
    // U+3002 folds to `.` by default in the NFKC modes, which lets the token
    // tail span it; an explicit `false` keeps the ideographic full stop.
    assert_eq!(
        redactor
            .scrub_folded(
                "sk-ab\u{3002}c12345",
                Some("nfkc_invisible"),
                None,
                None,
                &[]
            )
            .expect("the NFKC default"),
        ""
    );
    assert_eq!(
        redactor
            .scrub_folded(
                "sk-ab\u{3002}c12345",
                Some("nfkc_invisible"),
                Some(false),
                None,
                &[],
            )
            .expect("an explicit opt-out"),
        "sk-ab\u{3002}c12345"
    );
    // `fold_fullstop` is a NFKC-mode argument: asking a table mode for it is
    // refused rather than silently ignored.
    for mode in [
        "minimal",
        "renderless",
        "default_ignorable",
        "ascii_printable",
    ] {
        assert_err(
            redactor.scrub_folded("sk-abc12345", Some(mode), Some(true), None, &[]),
            ErrorCode::InvalidArgument,
        );
    }
}

#[test]
fn scrub_folded_caps_characters_and_refuses_unknown_modes() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    ]}));
    assert_err(
        redactor.scrub_folded("a\u{200B}b", Some("minimal"), None, Some(1), &[]),
        ErrorCode::CharLimitExceeded,
    );
    assert_err(
        redactor.scrub_folded("\u{FDFA}", Some("nfkc_invisible"), None, Some(17), &[]),
        ErrorCode::CharLimitExceeded,
    );
    for mode in ["nope", "MINIMAL", "NFKC_invisible"] {
        assert_err(
            redactor.scrub_folded("x", Some(mode), None, None, &[]),
            ErrorCode::InvalidMode,
        );
    }
}

// --- the folded fire predicate -------------------------------------------

/// Did a folded scan redact? The specs below replace with `drop`, so a
/// non-empty fire is visible as a changed text.
fn dropping(redactor: &Redactor, text: &str, mode: Option<&str>) -> bool {
    redactor
        .scrub_folded(text, mode, None, None, &[])
        .expect("a folded scan")
        != text
}

#[test]
fn masked_fold_reveals_a_secret_split_by_a_neutralized_lone_surrogate() {
    // The boundary handed the core `U+FFFD` where a lone surrogate stood and the
    // surrogate's scalar index in the mask: `renderless` and `nfkc_renderless` then
    // drop the replacement like any other non-printable, so the split key is whole.
    // Without the mask, table-only `renderless` keeps printable `U+FFFD` as a
    // breaker while `nfkc_renderless` drops literal `U+FFFD` as part of its fold.
    let redactor = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "sk",
        "prefixes": ["sk-"],
        "min_tail": 4,
        "tail_charset": "token_dot"
    }]}));
    let masked = "sk-\u{FFFD}abc12345";
    assert!(
        !redactor.contains(masked).expect("a scan"),
        "the raw scan cannot span the replacement"
    );
    for mode in ["renderless", "nfkc_renderless", "ascii_printable"] {
        assert_eq!(
            redactor
                .scrub_folded(masked, Some(mode), None, None, &[3])
                .unwrap_or_else(|error| panic!("{mode}: {}", error.to_json())),
            "***",
            "{mode} with the mask"
        );
        assert!(
            redactor
                .contains_folded(masked, Some(mode), None, None, &[3])
                .expect("runs"),
            "{mode} with the mask"
        );
        assert_eq!(
            redactor
                .contains_folded(masked, Some(mode), None, None, &[])
                .expect("runs"),
            redactor
                .scrub_folded(masked, Some(mode), None, None, &[])
                .expect("runs")
                != masked,
            "{mode} without the mask answers its own splice"
        );
    }
    assert_eq!(
        redactor
            .scrub_folded(masked, Some("minimal"), None, None, &[3])
            .expect("the minimal mode keeps the replacement"),
        masked
    );
    // Without a mask, table-only `renderless` keeps literal U+FFFD printable,
    // while `nfkc_renderless` drops literal U+FFFD to catch split secrets and
    // leaves unrelated text carrying U+FFFD untouched.
    assert_eq!(
        redactor
            .scrub_folded(masked, Some("renderless"), None, None, &[])
            .expect("runs"),
        masked
    );
    assert_eq!(
        redactor
            .scrub_folded(masked, Some("nfkc_renderless"), None, None, &[])
            .expect("runs"),
        "***"
    );
    assert_eq!(
        redactor
            .scrub_folded(
                "caf\u{FFFD} sk-\u{FFFD}abc12345",
                Some("nfkc_renderless"),
                None,
                None,
                &[]
            )
            .expect("runs"),
        "caf\u{FFFD} ***"
    );
    assert_eq!(
        redactor
            .scrub_folded("caf\u{FFFD}", Some("nfkc_renderless"), None, None, &[])
            .expect("runs"),
        "caf\u{FFFD}"
    );
}

#[test]
fn masked_fold_carries_the_mask_through_a_stage_splice() {
    // Stage 0 redacts a context value while preserving its `key ` frame, which still
    // holds the neutralized surrogate. Stage 1 needs two spaces after the trigger,
    // which exist only if that carried position still folds as non-printable.
    let redactor = compiled(json!({"rules": [
        {"kind": "context", "name": "value", "phrases": ["key"],
         "value_segments": [{"kind": "run", "charset": "token"}],
         "sep_chars": " ", "max_sep_bytes": 2,
         "left_boundary": "none", "right_boundary": "none"},
        {"kind": "prefix", "name": "frame", "prefixes": ["key"],
         "min_tail": 2, "tail_charset": {"chars": " "},
         "left_boundary": "none", "stage": 1}
    ]}));
    let text = "key \u{FFFD} value";
    assert_eq!(
        redactor
            .scrub_folded(text, Some("renderless"), None, None, &[4])
            .expect("a folded scan"),
        "******"
    );
    assert!(
        redactor
            .contains_folded(text, Some("renderless"), None, None, &[4])
            .expect("runs")
    );
}

#[test]
fn contains_folded_detects_through_invisibles_across_modes_and_stages() {
    // Stage 0 never matches, so stage 1 must reach the SAME single fold.
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
         "replace": {"mode": "drop"}},
        {"kind": "prefix", "name": "later", "prefixes": ["ak-"], "min_tail": 4,
         "stage": 1, "replace": {"mode": "drop"}}
    ]}));
    let cases = [
        ("sk-abc12345", None),
        ("sk-\u{200B}abc12345", Some("ascii_printable")),
        ("sk-\u{200B}abc12345", Some("renderless")),
        // U+034F is Default Ignorable but outside the minimal set, so these
        // two cases distinguish the modes rather than repeating U+200B.
        ("sk-\u{034F}abc12345", Some("default_ignorable")),
        ("sk-\u{034F}abc12345", Some("minimal")),
        ("ak-\u{200B}abc12345", Some("ascii_printable")),
        ("ak-abc12345", Some("minimal")),
        ("nothing \u{200B}here", Some("ascii_printable")),
        ("sk-ab", Some("ascii_printable")),
        ("", Some("ascii_printable")),
        // The NFKC modes reach the same fire predicate: a fullwidth hyphen,
        // DI fillers, and (for the renderless rule set) the Turkish dotted I.
        ("sk\u{FF0D}abc12345", Some("nfkc_invisible")),
        ("sk\u{FF0D}abc12345", Some("nfkc_default_ignorable")),
        ("sk-\u{2063}abc12345", Some("nfkc_default_ignorable")),
        ("sk-\u{2063}abc12345", Some("nfkc_invisible")),
        ("sk-İbc12345", Some("nfkc_renderless")),
        ("sk-İbc12345", Some("nfkc_default_ignorable")),
        ("sk-İbc12345", Some("nfkc_invisible")),
        ("sk-\u{3164}abc12345", Some("nfkc_renderless")),
        ("sk-\u{3164}abc12345", Some("nfkc_default_ignorable")),
        ("sk-\u{3164}abc12345", Some("nfkc_invisible")),
    ];
    for (text, mode) in cases {
        assert_eq!(
            redactor
                .contains_folded(text, mode, None, None, &[])
                .expect("runs"),
            dropping(&redactor, text, mode),
            "contains_folded disagrees with scrub_folded on {text:?} in {mode:?}"
        );
    }
    // The identity fold answers exactly `contains`.
    for text in ["sk-abc12345", "ak-abc12345", "nothing here", "sk-ab", ""] {
        assert_eq!(
            redactor
                .contains_folded(text, Some("ascii_printable"), None, None, &[])
                .expect("runs"),
            redactor.contains(text).expect("a scan"),
            "the identity fold did not answer `contains` for {text:?}"
        );
    }
}

#[test]
fn contains_folded_answers_the_fire_predicate_not_a_text_difference() {
    // The replacement reproduces the match, so the scrub returns the input
    // unchanged while the rule demonstrably fires.
    let redactor = compiled(json!({"rules": [{
        "kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
        "replace": {"mode": "literal", "value": "sk-abc12345"}
    }]}));
    let text = "sk-abc12345";
    assert_eq!(
        redactor
            .scrub_folded(text, None, None, None, &[])
            .expect("a scan"),
        text
    );
    assert!(
        redactor
            .contains_folded(text, None, None, None, &[])
            .expect("runs")
    );
    assert!(redactor.contains(text).expect("a scan"));
}

#[test]
fn contains_folded_validates_the_folded_capture() {
    // Folding drops the zero-width space, so the folded text holds a
    // Luhn-valid 16-digit run. The validator reads that folded capture, so
    // the rule fires and the original evasive span is what gets spliced.
    let redactor = compiled(json!({"rules": [{
        "kind": "segment",
        "name": "card",
        "segments": [{"kind": "run", "charset": "digits", "min": 16, "max": 16}],
        "left_boundary": "none",
        "right_boundary": "none",
        "validator": "luhn",
        "replace": {"mode": "drop"}
    }]}));
    let evasive = "4111111111111\u{200B}111";
    assert_eq!(redactor.scrub(evasive).expect("a scan"), evasive);
    assert!(
        redactor
            .contains_folded(evasive, Some("ascii_printable"), None, None, &[])
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(evasive, Some("ascii_printable"), None, None, &[])
            .expect("runs"),
        ""
    );
    let report = parse_json(
        &redactor
            .find_spans_folded_json(evasive, Some("ascii_printable"), None, None, true, &[])
            .expect("runs"),
    );
    assert_eq!(
        spans(&report),
        vec![(0, evasive.encode_utf16().count(), "card".to_owned())]
    );

    // The folded-invalid control: the same shape with a wrong check digit
    // matches the rule and is rejected on the folded bytes.
    let invalid = "4111111111111\u{200B}112";
    assert_eq!(
        redactor
            .scrub_folded(invalid, Some("ascii_printable"), None, None, &[])
            .expect("runs"),
        invalid
    );

    // Mode isolation: U+2063 is Default Ignorable but outside the minimal
    // set, so only the modes that drop it reveal the run.
    let split = "4111\u{2063}888888881881";
    assert!(
        !redactor
            .contains_folded(split, Some("minimal"), None, None, &[])
            .expect("runs")
    );
    assert!(
        redactor
            .contains_folded(split, Some("default_ignorable"), None, None, &[])
            .expect("runs")
    );
}

#[test]
fn folded_lane_validators_match_a_card_split_by_invisibles() {
    let redactor = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "card",
        "prefixes": ["ACM-"],
        "min_tail": 16,
        "tail_charset": "digits",
        "left_boundary": "none",
        "right_boundary": "none",
        "validator": "luhn",
        "replace": {"mode": "mask_capture"}
    }]}));
    for text in [
        "ACM-4012\u{200B}8888\u{200B}8888\u{200B}1881",
        "ACM-\u{200B}4012888888881881",
    ] {
        assert_eq!(redactor.scrub(text).expect("a scan"), text);
        assert!(
            redactor
                .contains_folded(text, Some("nfkc_default_ignorable"), None, None, &[])
                .expect("runs")
        );
        assert_eq!(
            redactor
                .scrub_folded(text, Some("nfkc_default_ignorable"), None, None, &[])
                .expect("runs"),
            "ACM-***",
            "{text:?}"
        );
        for resolve_overlaps in [true, false] {
            let report = parse_json(
                &redactor
                    .find_spans_folded_json(
                        text,
                        Some("nfkc_default_ignorable"),
                        None,
                        None,
                        resolve_overlaps,
                        &[],
                    )
                    .expect("runs"),
            );
            assert_eq!(
                spans(&report),
                vec![(0, text.encode_utf16().count(), "card".to_owned())],
                "{text:?} resolve={resolve_overlaps}"
            );
        }
    }
}

#[test]
fn folded_lanes_do_not_share_validator_memoization() {
    // The raw and folded lanes hold different bytes at the same offsets. A
    // shared scan would replay the folded verdict for the raw capture and
    // report a raw span that no rule validated.
    let sk = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "sk",
        "prefixes": ["sk-"],
        "min_tail": 1,
        "max_tail": 5,
        "tail_charset": "non_ws_delim",
        "validator": "has_digit"
    }]}));
    let text = "sk-a\u{200B}a111";
    let report = parse_json(
        &sk.find_spans_folded_json(text, Some("minimal"), None, None, false, &[])
            .expect("runs"),
    );
    assert_eq!(
        spans(&report),
        vec![(0, text.encode_utf16().count(), "sk".to_owned())]
    );

    let acm = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "acm",
        "prefixes": ["ACM-"],
        "min_tail": 1,
        "max_tail": 16,
        "tail_charset": "non_ws_delim",
        "left_boundary": "token",
        "right_boundary": "none",
        "validator": "has_digit"
    }]}));
    let text = "ACM-\u{FF11}\u{FF12}\u{FF13}\u{FF14}abcdefghijkl";
    let report = parse_json(
        &acm.find_spans_folded_json(text, Some("nfkc_invisible"), None, None, false, &[])
            .expect("runs"),
    );
    assert_eq!(
        spans(&report),
        vec![(0, text.encode_utf16().count(), "acm".to_owned())]
    );
}

#[test]
fn an_allowlisted_region_outranks_a_nested_valid_card() {
    let cv = |allow_prefixes: Value| {
        compiled(json!({"rules": [{
            "kind": "kv",
            "name": "card",
            "keys": ["password"],
            "key_match": "substring",
            "anchors": [],
            "quote_modes": ["unquoted"],
            "allow_prefixes": allow_prefixes,
            "validator": "luhn",
            "replace": {"mode": "mask_capture"}
        }]}))
    };
    // A zero-width space hides the key from the raw lane and a fullwidth `=`
    // hides the nested pair, so only the folded lane sees either.
    let text = "pass\u{200B}word=vault:password\u{FF1D}378282246310005";
    let exempt = cv(json!(["vault:"]));
    assert!(!exempt.contains(text).expect("a scan"));
    assert_eq!(
        exempt
            .scrub_folded(text, Some("nfkc_default_ignorable"), None, None, &[])
            .expect("runs"),
        text
    );
    assert!(
        !exempt
            .contains_folded(text, Some("nfkc_default_ignorable"), None, None, &[])
            .expect("runs")
    );

    // Removing the allowlist reveals the nested card.
    let revealed = cv(json!([]));
    assert!(
        revealed
            .contains_folded(text, Some("nfkc_default_ignorable"), None, None, &[])
            .expect("runs")
    );
    assert_eq!(
        revealed
            .scrub_folded(text, Some("nfkc_default_ignorable"), None, None, &[])
            .expect("runs"),
        "pass\u{200B}word=vault:password\u{FF1D}***"
    );
}

#[test]
fn a_folded_rejection_never_hides_a_raw_survivor() {
    let redactor = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "card",
        "prefixes": ["ACM-"],
        "min_tail": 16,
        "tail_charset": "digits",
        "left_boundary": "none",
        "right_boundary": "none",
        "validator": "luhn",
        "replace": {"mode": "mask_capture"}
    }]}));
    // The raw lane accepts the 16 ASCII digits. The folded lane sees the
    // trailing fullwidth digit as a 17th digit and rejects, and the union
    // must still redact the raw span.
    let text = "ACM-4111888888881881\u{FF11}";
    assert!(redactor.contains(text).expect("a scan"));
    assert!(
        redactor
            .contains_folded(text, Some("nfkc_invisible"), None, None, &[])
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(text, Some("nfkc_invisible"), None, None, &[])
            .expect("runs"),
        "ACM-***\u{FF11}"
    );
}

#[test]
fn contains_folded_enforces_the_fold_arguments() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    ]}));
    assert_err(
        redactor.contains_folded("a\u{200B}b", Some("minimal"), None, Some(1), &[]),
        ErrorCode::CharLimitExceeded,
    );
    for mode in ["nope", "MINIMAL", "NFKC_invisible"] {
        assert_err(
            redactor.contains_folded("x", Some(mode), None, None, &[]),
            ErrorCode::InvalidMode,
        );
    }
    for mode in ["minimal", "renderless", "ascii_printable"] {
        assert_err(
            redactor.contains_folded("x", Some(mode), Some(true), None, &[]),
            ErrorCode::InvalidArgument,
        );
    }
    assert!(
        redactor
            .contains_folded("sk-abc12345", Some("ascii_printable"), None, Some(64), &[])
            .expect("a cap the fold stays within")
    );
    assert!(
        !redactor
            .contains_folded("sk-ab", Some("ascii_printable"), None, Some(64), &[])
            .expect("runs")
    );
}

// --- folded span reports --------------------------------------------------

#[test]
fn find_spans_folded_reports_the_resolved_and_unresolved_scans_in_utf16() {
    let redactor = compiled(json!({"rules": [
        {
            "kind": "segment", "name": "abc",
            "segments": [{"kind": "literal", "value": "abcdefghij"}],
            "left_boundary": "none", "right_boundary": "none"
        },
        {
            "kind": "segment", "name": "bcd",
            "segments": [{"kind": "literal", "value": "fghijklmno"}],
            "left_boundary": "none", "right_boundary": "none"
        }
    ]}));
    // The astral prefix is two UTF-16 code units but one scalar: the report is
    // the caller's coordinate space in both modes.
    let text = "🔐abcdefghijklmno";
    let resolved = parse_json(
        &redactor
            .find_spans_folded_json(text, Some("nfkc_invisible"), None, None, true, &[])
            .expect("a folded scan"),
    );
    assert_eq!(spans(&resolved), vec![(2, 17, "abc".to_owned())]);
    let unresolved = parse_json(
        &redactor
            .find_spans_folded_json(text, Some("nfkc_invisible"), None, None, false, &[])
            .expect("an unresolved scan"),
    );
    assert_eq!(
        spans(&unresolved),
        vec![(2, 12, "abc".to_owned()), (7, 17, "bcd".to_owned())],
        "the unresolved report keeps the partial overlap"
    );
    // An identity fold's report is the plain scan's, so the two entry points
    // cannot disagree about what the same text redacts.
    assert_eq!(
        spans(&parse_json(
            &redactor.find_spans_json(text, true).expect("a scan")
        )),
        spans(&resolved)
    );
    assert_eq!(
        spans(&parse_json(
            &redactor.find_spans_json(text, false).expect("a scan")
        )),
        spans(&unresolved)
    );
}

#[test]
fn find_spans_folded_slices_the_input_where_the_folded_scan_splices() {
    let redactor = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "sk",
        "prefixes": ["sk-"],
        "min_tail": 4,
        "tail_charset": "token_dot"
    }]}));
    // The fullwidth hyphen folds to `-`, so only the fold reveals the secret;
    // the span still names the caller's original text.
    let text = "🔐 sk－abc12345 tail";
    let found = parse_json(
        &redactor
            .find_spans_folded_json(text, Some("nfkc_invisible"), None, None, true, &[])
            .expect("a folded scan"),
    );
    let reported = spans(&found);
    assert_eq!(reported.len(), 1);
    let (start, end, rule) = &reported[0];
    assert_eq!(rule, "sk");
    assert_eq!(js_slice(text, *start, *end), "sk－abc12345");
    assert_eq!(
        redactor
            .scrub_folded(text, Some("nfkc_invisible"), None, None, &[])
            .expect("the same scan"),
        "🔐 *** tail"
    );

    // A masked lone surrogate is non-printable in every stage, so the reported
    // span covers the original (neutralized) character between the halves.
    let split = "sk-\u{FFFD}abc12345";
    let masked = parse_json(
        &redactor
            .find_spans_folded_json(split, Some("renderless"), None, None, true, &[3])
            .expect("a masked scan"),
    );
    assert_eq!(spans(&masked), vec![(0, 12, "sk".to_owned())]);
    assert_eq!(
        redactor
            .scrub_folded(split, Some("renderless"), None, None, &[3])
            .expect("the same scan"),
        "***"
    );
}

#[test]
fn find_spans_folded_enforces_the_fold_arguments() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    ]}));
    assert_err(
        redactor.find_spans_folded_json("a\u{200B}b", Some("minimal"), None, Some(1), true, &[]),
        ErrorCode::CharLimitExceeded,
    );
    assert_err(
        redactor.find_spans_folded_json("x", Some("nope"), None, None, true, &[]),
        ErrorCode::InvalidMode,
    );
    assert_err(
        redactor.find_spans_folded_json("x", Some("minimal"), Some(true), None, true, &[]),
        ErrorCode::InvalidArgument,
    );
}

// --- the span budget ------------------------------------------------------

#[test]
fn max_spans_refuses_instead_of_truncating() {
    let redactor = compiled(json!({
        "rules": [
            {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
        ],
        "max_spans": 1
    }));
    assert_eq!(
        redactor.scrub("sk-abc12345").expect("within the budget"),
        "***"
    );
    let two = "sk-abc12345 and sk-def67890";
    assert_err(redactor.scrub(two), ErrorCode::SpanLimitExceeded);
    assert_err(
        redactor.scrub_report_json(two),
        ErrorCode::SpanLimitExceeded,
    );
    assert_err(
        redactor.find_spans_json(two, true),
        ErrorCode::SpanLimitExceeded,
    );
    assert_err(
        redactor.find_spans_json(two, false),
        ErrorCode::SpanLimitExceeded,
    );
    assert_err(
        redactor.scrub_folded(
            "sk-ab\u{200B}c12345 and sk-de\u{200B}f67890",
            Some("ascii_printable"),
            None,
            None,
            &[],
        ),
        ErrorCode::SpanLimitExceeded,
    );
    // The fire predicates answer at the first surviving candidate, before any
    // budget applies: they detect, they do not splice.
    assert!(redactor.contains(two).expect("a scan"));
    assert!(
        redactor
            .contains_folded(
                "sk-ab\u{200B}c12345 and sk-de\u{200B}f67890",
                Some("ascii_printable"),
                None,
                None,
                &[],
            )
            .expect("runs")
    );
}

// --- input limits and overflow policy -------------------------------------

#[test]
fn max_input_chars_counts_scalar_values_across_every_scan() {
    let redactor = compiled(json!({
        "rules": [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}],
        "max_input_chars": 8
    }));
    assert_eq!(redactor.max_input_chars(), Some(8));
    assert_eq!(
        redactor.overflow_replacement(),
        None,
        "the default policy throws"
    );

    // `🔐sk-abcd` is eight Unicode scalars in nine UTF-16 code units: the cap
    // counts the scalar values the engine walks, as `max_chars` does.
    assert_eq!(
        redactor.scrub("🔐sk-abcd").expect("within the cap"),
        "🔐***"
    );
    assert_err(redactor.scrub("sk-abcdef"), ErrorCode::InputLimitExceeded);
    assert_err(
        redactor.contains("sk-abcdef"),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        redactor.find_spans_json("sk-abcdef", true),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        redactor.scrub_report_json("sk-abcdef"),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        redactor.scrub_folded("sk-abcdef", Some("ascii_printable"), None, None, &[]),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        redactor.contains_folded("sk-abcdef", Some("ascii_printable"), None, None, &[]),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        redactor.find_spans_folded_json(
            "sk-abcdef",
            Some("ascii_printable"),
            None,
            None,
            true,
            &[],
        ),
        ErrorCode::InputLimitExceeded,
    );
}

#[test]
fn a_rule_free_redactor_still_enforces_max_input_chars() {
    let redactor = compiled(json!({"rules": [], "max_input_chars": 3}));
    assert_eq!(redactor.scrub("abc").expect("the exact cap"), "abc");
    assert_err(redactor.scrub("abcd"), ErrorCode::InputLimitExceeded);
    assert_err(redactor.contains("abcd"), ErrorCode::InputLimitExceeded);
    assert_err(
        redactor.scrub_folded("abcd", Some("ascii_printable"), None, None, &[]),
        ErrorCode::InputLimitExceeded,
    );
}

#[test]
fn redact_policy_answers_fail_closed_while_span_reports_refuse() {
    let spec = json!({
        "rules": [{"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}],
        "max_input_chars": 4,
        "on_limit_exceeded": "redact"
    });
    let redactor = compiled(spec.clone());
    assert_eq!(redactor.overflow_replacement().as_deref(), Some("***"));
    let over = "sk-abc12345";
    assert_eq!(redactor.scrub(over).expect("redacted"), "***");
    assert!(redactor.contains(over).expect("fail closed"));
    assert_eq!(
        redactor
            .scrub_folded(over, Some("ascii_printable"), None, None, &[])
            .expect("redacted"),
        "***"
    );
    assert!(
        redactor
            .contains_folded(over, Some("ascii_printable"), None, None, &[])
            .expect("fail closed")
    );

    // A span report can never be fabricated from an input it did not scan.
    assert_err(
        redactor.find_spans_json(over, true),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        redactor.scrub_report_json(over),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        redactor.find_spans_folded_json(over, Some("ascii_printable"), None, None, true, &[]),
        ErrorCode::InputLimitExceeded,
    );

    // The policy answers limit overflows only: an incoherent option still
    // reports itself, and the fold arguments win over the input cap exactly as
    // they do under `"throw"`.
    assert_err(
        redactor.scrub_folded(over, Some("nope"), None, None, &[]),
        ErrorCode::InvalidMode,
    );
    assert_eq!(
        redactor
            .scrub_folded(over, Some("minimal"), None, None, &[])
            .expect("redacted"),
        "***"
    );
    assert_err(
        redactor.scrub_folded(over, Some("minimal"), Some(true), None, &[]),
        ErrorCode::InvalidArgument,
    );

    // A custom replacement is the redact answer, never a rule's own text.
    let mut custom = spec;
    custom["overflow_replacement"] = json!("[too long]");
    let redactor = compiled(custom);
    assert_eq!(
        redactor.overflow_replacement().as_deref(),
        Some("[too long]")
    );
    assert_eq!(redactor.scrub(over).expect("redacted"), "[too long]");
}

#[test]
fn limit_options_fail_closed_at_compile_time() {
    for spec in [
        json!({"rules": [], "on_limit_exceeded": "ignore"}),
        json!({"rules": [], "on_limit_exceeded": 1}),
        json!({"rules": [], "overflow_replacement": "***"}),
        json!({"rules": [], "on_limit_exceeded": "throw", "overflow_replacement": "***"}),
        json!({"rules": [], "max_input_chars": -1}),
        json!({"rules": [], "max_input_chars": 4_294_967_296u64}),
    ] {
        assert_err(
            Redactor::from_json(&spec.to_string()),
            ErrorCode::InvalidSpec,
        );
    }
    // `"throw"` is the default, and an explicit `null` replacement is absent.
    for spec in [
        json!({"rules": []}),
        json!({"rules": [], "on_limit_exceeded": "throw"}),
        json!({"rules": [], "on_limit_exceeded": null, "overflow_replacement": null}),
    ] {
        let redactor = compiled(spec);
        assert_eq!(redactor.max_input_chars(), None);
        assert_eq!(redactor.overflow_replacement(), None);
    }
    let redactor = compiled(json!({"rules": [], "max_input_chars": 4_294_967_295u64}));
    assert_eq!(redactor.max_input_chars(), Some(u32::MAX));
}

// --- bounded rounds -------------------------------------------------------

/// A two-link cascade that needs a second round: stage 1 turns `G` into `XY`
/// and stage 0 expands `XY`, so no single staged pass can see both.
fn cascade() -> Value {
    json!({"rules": [
        {"kind": "literals", "name": "grow", "literals": ["G"], "stage": 1,
         "replace": {"mode": "literal", "value": "XY"}},
        {"kind": "literals", "name": "expand", "literals": ["XY"], "stage": 0,
         "replace": {"mode": "literal", "value": "abcdefghijkl"}}
    ]})
}

/// Two rules that undo each other across stages, so no round is ever the
/// zero-edit fixed point convergence requires.
fn ping_pong() -> Value {
    json!({"rules": [
        {"kind": "literals", "name": "forward", "literals": ["a"], "stage": 0,
         "replace": {"mode": "literal", "value": "b"}},
        {"kind": "literals", "name": "back", "literals": ["b"], "stage": 1,
         "replace": {"mode": "literal", "value": "a"}}
    ], "max_rounds": 2})
}

#[test]
fn max_rounds_defaults_to_one_staged_pass() {
    assert_eq!(
        compiled(cascade()).scrub("G").expect("a scan"),
        "XY",
        "one round is the single pass every earlier release ran"
    );
    let explicit = compiled(json!({"rules": [], "max_rounds": 1}));
    assert_eq!(explicit.scrub("unchanged").expect("a scan"), "unchanged");
}

#[test]
fn a_second_round_converges_a_cascade_on_every_scan() {
    let mut spec = cascade();
    spec["max_rounds"] = json!(2);
    let redactor = compiled(spec);
    assert_eq!(redactor.scrub("G").expect("a scan"), "abcdefghijkl");
    assert_eq!(
        redactor
            .scrub_folded("G", Some("ascii_printable"), None, None, &[])
            .expect("a scan"),
        "abcdefghijkl"
    );
    assert!(redactor.contains("G").expect("a scan"));
    let report = parse_json(&redactor.scrub_report_json("G").expect("a report"));
    assert_eq!(report["text"], "abcdefghijkl");
    assert_eq!(
        parse_json(&redactor.find_spans_json("G", true).expect("a report")),
        report["spans"],
        "the report and the resolved span list answer the same geometry"
    );
    assert_eq!(
        spans(&parse_json(
            &redactor
                .find_spans_folded_json("G", Some("ascii_printable"), None, None, true, &[])
                .expect("a report")
        )),
        spans(&report),
        "the folded pipeline converges to the same geometry"
    );
}

#[test]
fn max_rounds_refuses_a_value_outside_its_range_or_a_null() {
    for spec in [
        json!({"rules": [], "max_rounds": null}),
        json!({"rules": [], "max_rounds": 0}),
        json!({"rules": [], "max_rounds": 33}),
        json!({"rules": [], "max_rounds": -1}),
        json!({"rules": [], "max_rounds": 1.5}),
        // A float that happens to hold an integer value is still not an integer:
        // a document written by a JSON emitter that spells `2` as `2.0` is
        // reported, not rounded into the budget the caller may have meant.
        json!({"rules": [], "max_rounds": 2.0}),
        json!({"rules": [], "max_rounds": true}),
        json!({"rules": [], "max_rounds": "2"}),
    ] {
        assert_err(
            Redactor::from_json(&spec.to_string()),
            ErrorCode::InvalidSpec,
        );
    }
    // Both ends of the documented range are accepted.
    for max_rounds in [1u32, 32] {
        compiled(json!({"rules": [], "max_rounds": max_rounds}));
    }
}

#[test]
fn a_scan_that_never_converges_refuses_with_the_round_code() {
    let redactor = compiled(ping_pong());
    // Original-coordinate inspection never starts the multi-round splice.
    assert_eq!(
        spans(&parse_json(
            &redactor.find_spans_json("a", false).expect("single input")
        )),
        vec![(0, 1, "forward".to_owned())]
    );
    assert_eq!(
        parse_json(&redactor.matched_labels_json("a").expect("single input")),
        json!(["forward"])
    );
    assert_eq!(
        spans(&parse_json(
            &redactor
                .find_spans_folded_json("a", Some("ascii_printable"), None, None, false, &[])
                .expect("single input")
        )),
        vec![(0, 1, "forward".to_owned())]
    );
    assert_eq!(
        parse_json(
            &redactor
                .matched_labels_folded_json("a", Some("ascii_printable"), None, None, &[])
                .expect("single input")
        ),
        json!(["forward"])
    );
    assert_err(redactor.scrub("a"), ErrorCode::RoundLimitExceeded);
    assert_err(
        redactor.scrub_folded("a", Some("ascii_printable"), None, None, &[]),
        ErrorCode::RoundLimitExceeded,
    );
    assert_err(
        redactor.scrub_report_json("a"),
        ErrorCode::RoundLimitExceeded,
    );
    assert_err(
        redactor.find_spans_json("a", true),
        ErrorCode::RoundLimitExceeded,
    );
    assert_err(
        redactor.find_spans_folded_json("a", Some("ascii_printable"), None, None, true, &[]),
        ErrorCode::RoundLimitExceeded,
    );
}

#[test]
fn the_redact_policy_answers_a_round_overflow_only_where_it_can() {
    let mut spec = ping_pong();
    spec["on_limit_exceeded"] = json!("redact");
    spec["overflow_replacement"] = json!("[overflow]");
    let redactor = compiled(spec);
    // The one answer a scrub can give without settling the text is the
    // compiled overflow replacement, never a partly converged string.
    assert_eq!(redactor.scrub("a").expect("redacted"), "[overflow]");
    assert_eq!(
        redactor
            .scrub_folded("a", Some("ascii_printable"), None, None, &[])
            .expect("redacted"),
        "[overflow]"
    );
    // The fire predicate is the single-input inspection, which never runs a
    // second round, so it answers from its own scan rather than the round cap.
    assert!(redactor.contains("a").expect("a scan"));
    assert!(
        redactor
            .contains_folded("a", Some("ascii_printable"), None, None, &[])
            .expect("a scan")
    );
    // A report or a classification can never be fabricated from a text the
    // engine could not settle, whatever the policy says.
    assert_err(
        redactor.scrub_report_json("a"),
        ErrorCode::RoundLimitExceeded,
    );
    assert_err(
        redactor.find_spans_json("a", true),
        ErrorCode::RoundLimitExceeded,
    );
    assert_err(
        redactor.find_spans_folded_json("a", Some("ascii_printable"), None, None, true, &[]),
        ErrorCode::RoundLimitExceeded,
    );
}

#[test]
fn portable_spec_observations_hold_on_the_wasm_surface() {
    let portable = parse_json(PORTABLE_SPEC);
    let redactor =
        Redactor::from_json(&portable["spec"].to_string()).expect("a valid portable spec");
    let mode = portable["fold_mode"].as_str().expect("a fold mode");
    for case in portable["within_cap"].as_array().expect("within-cap cases") {
        let name = case["name"].as_str().expect("a case name");
        let text = case["text"].as_str().expect("a text");
        let expected = case["scrub"].as_str().expect("the scrubbed text");
        assert_eq!(redactor.scrub(text).expect("a scan"), expected, "{name}");
        assert_eq!(
            redactor
                .scrub_folded(text, Some(mode), None, None, &[])
                .expect("a folded scan"),
            case["scrub_folded"].as_str().expect("the folded text"),
            "{name}"
        );
        assert_eq!(
            redactor.contains(text).expect("a scan"),
            case["contains"].as_bool().expect("a boolean"),
            "{name}"
        );
        assert_eq!(
            redactor
                .contains_folded(text, Some(mode), None, None, &[])
                .expect("a folded scan"),
            case["contains_folded"].as_bool().expect("a boolean"),
            "{name}"
        );
        assert_eq!(
            parse_json(&redactor.find_spans_json(text, true).expect("a report")),
            case["spans"],
            "{name}"
        );
        assert_eq!(
            parse_json(
                &redactor
                    .find_spans_folded_json(text, Some(mode), None, None, true, &[])
                    .expect("a report")
            ),
            case["folded_spans"],
            "{name}"
        );
        let report = parse_json(&redactor.scrub_report_json(text).expect("a report"));
        assert_eq!(report["text"].as_str().expect("a text"), expected, "{name}");
        assert_eq!(report["spans"], case["spans"], "{name}");
        assert_eq!(
            parse_json(&redactor.matched_labels_json(text).expect("a report")),
            case["labels"],
            "{name}"
        );
        assert_eq!(
            parse_json(
                &redactor
                    .matched_labels_folded_json(text, Some(mode), None, None, &[])
                    .expect("a report")
            ),
            case["labels_folded"],
            "{name}"
        );
    }

    // A limit overflow is the compiled policy's answer for scrubs and the fire
    // predicate, and an unconditional refusal for every report.
    let replacement = portable["spec"]["overflow_replacement"]
        .as_str()
        .expect("a replacement");
    for case in portable["over_cap"].as_array().expect("over-cap cases") {
        let name = case["name"].as_str().expect("a case name");
        let text = case["text"].as_str().expect("a text");
        assert_eq!(
            redactor.scrub(text).expect("redacted"),
            replacement,
            "{name}"
        );
        assert_eq!(
            redactor
                .scrub_folded(text, Some(mode), None, None, &[])
                .expect("redacted"),
            replacement,
            "{name}"
        );
        assert!(redactor.contains(text).expect("fail closed"), "{name}");
        assert!(
            redactor
                .contains_folded(text, Some(mode), None, None, &[])
                .expect("fail closed"),
            "{name}"
        );
        assert_err(
            redactor.find_spans_json(text, true),
            ErrorCode::InputLimitExceeded,
        );
        assert_err(
            redactor.scrub_report_json(text),
            ErrorCode::InputLimitExceeded,
        );
        assert_err(
            redactor.find_spans_folded_json(text, Some(mode), None, None, true, &[]),
            ErrorCode::InputLimitExceeded,
        );
        assert_err(
            redactor.matched_labels_json(text),
            ErrorCode::InputLimitExceeded,
        );
        assert_err(
            redactor.matched_labels_folded_json(text, Some(mode), None, None, &[]),
            ErrorCode::InputLimitExceeded,
        );
    }
}

// --- fail-closed specs ----------------------------------------------------

fn rule_spec(rule: Value) -> String {
    json!({"rules": [rule]}).to_string()
}

#[test]
fn unknown_fields_fail_closed_at_every_nesting_level() {
    let cases = [
        json!({"rules": [], "extra": true}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1, "typo": 1}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": "digits", "min": 1, "typo": 1}]}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": {"chars": "01", "typo": 1}, "min": 1}]}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": "digits", "min": 1}],
            "left_boundary": {"exclude": {"chars": "a", "typo": 1}}}]}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1,
                          "replace": {"mode": "literal", "value": "x", "mask": "y"}}]}),
    ];
    for spec in cases {
        assert_err(
            Redactor::from_json(&spec.to_string()),
            ErrorCode::InvalidSpec,
        );
    }
}

#[test]
fn unknown_vocabulary_and_bad_values_fail_closed() {
    let unknown_terms = [
        json!({"rules": [{"kind": "mystery", "name": "x"}]}),
        json!({"rules": [{"kind": "builtin", "name": "x", "builtin": "log:nope"}]}),
        json!({"rules": [{"kind": "builtin", "name": "x", "builtin": "nope:jwt_tokens"}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "mystery"}]}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": "mystery", "min": 1}]}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": "digits", "min": 1}],
            "left_boundary": "mystery"}]}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1, "validator": "regex"}]}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1, "replace": {"mode": "mystery"}}]}),
        json!({"rules": [{"kind": "context", "name": "x", "phrases": ["a"],
                          "redact_target": "mystery"}]}),
        json!({"rules": [{"kind": "kv", "name": "x", "keys": ["a"],
                          "key_match": "mystery"}]}),
        json!({"rules": [{"kind": "kv", "name": "x", "keys": ["a"],
                          "anchors": ["mystery"]}]}),
        json!({"rules": [{"kind": "kv", "name": "x", "keys": ["a"],
                          "quote_modes": ["mystery"]}]}),
    ];
    for spec in unknown_terms {
        assert_err(
            Redactor::from_json(&spec.to_string()),
            ErrorCode::InvalidRule,
        );
    }

    let invalid_specs = [
        json!({"rules": "nope"}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": "sk-",
                          "min_tail": 4}]}),
        json!({"rules": [{"kind": "prefix", "name": "", "prefixes": ["a"],
                          "min_tail": 1}]}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1, "stage": 4}]}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1, "priority": 100000}]}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": -1}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "delimited", "delim": "//", "charset": "digits"}]}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": {"chars": ""}, "min": 1}]}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "run", "charset": "digits", "min": 4, "max": 2}]}]}),
        json!({"rules": [{"kind": "segment", "name": "x", "segments": [
            {"kind": "repeat",
             "item": {"kind": "literal", "value": "a"}, "min": 1}]}]}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1,
                          "replace": {"mode": "template", "template": "<{nope}>"}}]}),
        json!({"rules": [{"kind": "builtin", "name": "x", "builtin": "log:jwt_tokens",
                          "replace": {"mode": "mask_capture"}}]}),
        json!({"rules": [{"kind": "builtin", "name": "x", "builtin": "log:jwt_tokens",
                          "validator": "has_digit"}]}),
        json!({"rules": [], "max_spans": -1}),
        json!({"rules": [], "max_spans": 5000000000u64}),
        json!({"rules": [{"kind": "prefix", "name": "x", "prefixes": ["a"],
                          "min_tail": 1, "max_tail": 5000000000u64}]}),
        json!({"salt": "x"}),
    ];
    for spec in invalid_specs {
        assert_err(
            Redactor::from_json(&spec.to_string()),
            ErrorCode::InvalidSpec,
        );
    }

    assert_err(Redactor::from_json("not json"), ErrorCode::InvalidJson);
    assert_err(Redactor::from_json("[]"), ErrorCode::InvalidSpec);
}

#[test]
fn deeply_nested_json_specs_fail_closed_at_parse_limit() {
    // Pins the parser's recursion-depth boundary documented under `# Hostile specs`:
    // inputs beyond serde_json's nesting cap are rejected as invalid JSON before
    // spec conversion runs.
    let deep = format!("{}{}", "[".repeat(200), "]".repeat(200));
    assert_err(Redactor::from_json(&deep), ErrorCode::InvalidJson);
    assert_err(KeyMatcher::from_json(&deep), ErrorCode::InvalidJson);
}

#[test]
fn an_empty_rules_array_is_the_identity() {
    let redactor = compiled(json!({"rules": []}));
    assert_eq!(redactor.scrub("unchanged").expect("a scan"), "unchanged");
    assert!(!redactor.contains("unchanged").expect("a scan"));
}

#[test]
fn spec_integer_upper_bound_is_inclusive() {
    let redactor = compiled(json!({
        "rules": [{
            "kind": "prefix", "name": "sk", "prefixes": ["sk-"],
            "min_tail": 1, "max_tail": u32::MAX
        }],
        "max_spans": u32::MAX
    }));
    assert_eq!(redactor.scrub("sk-abc12345").expect("a scan"), "***");
}

#[test]
fn spec_integer_ceiling_distinguishes_parser_and_semantic_limits() {
    let ceiling = u64::from(u32::MAX);
    let over = ceiling + 1;
    let prefix = |fields: Value| {
        let mut rule = json!({
            "kind": "prefix", "name": "x", "prefixes": ["sk-"], "min_tail": 1
        });
        for (key, value) in fields.as_object().expect("fields") {
            rule[key] = value.clone();
        }
        json!({"rules": [rule]})
    };
    let segment = |segment: Value| json!({"rules": [{"kind": "segment", "name": "x", "segments": [segment]}]});

    let parser_bounded = [
        (
            "min_tail",
            prefix(json!({"min_tail": ceiling})),
            prefix(json!({"min_tail": over})),
        ),
        (
            "max_tail",
            prefix(json!({"max_tail": ceiling})),
            prefix(json!({"max_tail": over})),
        ),
        (
            "min",
            segment(json!({"kind": "run", "charset": "digits", "min": ceiling})),
            segment(json!({"kind": "run", "charset": "digits", "min": over})),
        ),
        (
            "max",
            segment(json!({"kind": "run", "charset": "digits", "min": 1, "max": ceiling})),
            segment(json!({"kind": "run", "charset": "digits", "min": 1, "max": over})),
        ),
        (
            "min_parts",
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_parts": ceiling}),
            ),
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_parts": over}),
            ),
        ),
        (
            "max_parts",
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_parts": 1, "max_parts": ceiling}),
            ),
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_parts": 1, "max_parts": over}),
            ),
        ),
        (
            "min_part_len",
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_part_len": ceiling}),
            ),
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_part_len": over}),
            ),
        ),
        (
            "max_part_len",
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_part_len": 1, "max_part_len": ceiling}),
            ),
            segment(
                json!({"kind": "delimited", "delim": "/", "charset": "digits", "min_part_len": 1, "max_part_len": over}),
            ),
        ),
    ];
    for (field, accepted, refused) in parser_bounded {
        assert!(
            Redactor::from_json(&accepted.to_string()).is_ok(),
            "{field} accepts u32::MAX"
        );
        let error = Redactor::from_json(&refused.to_string())
            .err()
            .unwrap_or_else(|| panic!("{field} rejects u32::MAX + 1"));
        assert_eq!(error.code(), ErrorCode::InvalidSpec, "{field}");
        assert!(
            error
                .message()
                .contains(&format!("{field} must be an integer in 0..={}", u32::MAX)),
            "{field}: {}",
            error.message()
        );
    }

    let semantic_cases = [
        (
            "max_sep_bytes",
            json!({"rules": [{"kind": "context", "name": "x", "phrases": ["id"],
                "value_segments": [{"kind": "run", "charset": "digits", "min": 1}],
                "max_sep_bytes": ceiling}]}),
            json!({"rules": [{"kind": "context", "name": "x", "phrases": ["id"],
                "value_segments": [{"kind": "run", "charset": "digits", "min": 1}],
                "max_sep_bytes": over}]}),
            "max_sep_bytes must be in 1..=32",
        ),
        (
            "max",
            segment(
                json!({"kind": "repeat", "item": {"kind": "literal", "value": "a"}, "min": 1, "max": ceiling}),
            ),
            segment(
                json!({"kind": "repeat", "item": {"kind": "literal", "value": "a"}, "min": 1, "max": over}),
            ),
            "repeat max must be in 1..=16",
        ),
        (
            "min",
            segment(
                json!({"kind": "repeat", "item": {"kind": "literal", "value": "a"}, "min": ceiling, "max": 1}),
            ),
            segment(
                json!({"kind": "repeat", "item": {"kind": "literal", "value": "a"}, "min": over, "max": 1}),
            ),
            "repeat min must be <= max",
        ),
    ];
    for (field, accepted, refused, semantic) in semantic_cases {
        let semantic_error = Redactor::from_json(&accepted.to_string())
            .err()
            .unwrap_or_else(|| panic!("{field} reaches its semantic refusal at u32::MAX"));
        assert_eq!(semantic_error.code(), ErrorCode::InvalidSpec);
        assert!(
            semantic_error.message().contains(semantic),
            "{field}: {}",
            semantic_error.message()
        );
        let parser_error = Redactor::from_json(&refused.to_string())
            .err()
            .unwrap_or_else(|| panic!("{field} rejects u32::MAX + 1"));
        assert_eq!(parser_error.code(), ErrorCode::InvalidSpec);
        assert!(
            parser_error
                .message()
                .contains(&format!("{field} must be an integer in 0..={}", u32::MAX)),
            "{field}: {}",
            parser_error.message()
        );
    }

    let rounds = Redactor::from_json(&json!({"rules": [], "max_rounds": ceiling}).to_string())
        .err()
        .expect("u32::MAX passes the parser and reaches the semantic round cap");
    assert_eq!(rounds.code(), ErrorCode::InvalidSpec);
    assert!(
        rounds.message().contains("max_rounds must be in 1..=32"),
        "{}",
        rounds.message()
    );
    let rounds_over = Redactor::from_json(&json!({"rules": [], "max_rounds": over}).to_string())
        .err()
        .expect("u32::MAX + 1 is refused by the parser ceiling");
    assert_eq!(rounds_over.code(), ErrorCode::InvalidSpec);
    assert!(
        rounds_over.message().contains(&format!(
            "max_rounds must be an integer in 0..={}",
            u32::MAX
        )),
        "{}",
        rounds_over.message()
    );

    let accepted_limits =
        compiled(json!({"rules": [], "max_spans": ceiling, "max_input_chars": ceiling}));
    assert_eq!(accepted_limits.max_input_chars(), Some(u32::MAX));
    for (field, spec) in [
        ("max_spans", json!({"rules": [], "max_spans": over})),
        (
            "max_input_chars",
            json!({"rules": [], "max_input_chars": over}),
        ),
    ] {
        let error = Redactor::from_json(&spec.to_string())
            .err()
            .unwrap_or_else(|| panic!("{field} rejects u32::MAX + 1"));
        assert_eq!(error.code(), ErrorCode::InvalidSpec);
        assert!(
            error
                .message()
                .contains(&format!("{field} must be an integer in 0..={}", u32::MAX)),
            "{field}: {}",
            error.message()
        );
    }
    assert_eq!(
        accepted_limits.scrub("unchanged").expect("a scan"),
        "unchanged"
    );
}

#[test]
fn rule_cap_accepts_256_and_rejects_257() {
    let rule = |index: usize| {
        json!({"kind": "prefix", "name": format!("r{index}"),
               "prefixes": ["sk-"], "min_tail": 1})
    };
    let accepted: Vec<Value> = (0..256).map(rule).collect();
    assert!(Redactor::from_json(&json!({"rules": accepted}).to_string()).is_ok());
    let refused: Vec<Value> = (0..257).map(rule).collect();
    assert_err(
        Redactor::from_json(&json!({"rules": refused}).to_string()),
        ErrorCode::InvalidSpec,
    );
}

#[test]
fn nested_repeat_items_share_the_segment_budget() {
    let leaf = json!({"kind": "literal", "value": "a"});
    let nested = |depth: usize| {
        let mut segment = leaf.clone();
        for _ in 0..depth {
            segment = json!({"kind": "repeat", "item": segment, "min": 1, "max": 2});
        }
        rule_spec(json!({
            "kind": "segment",
            "name": "deep",
            "segments": [segment],
            "left_boundary": "none",
            "right_boundary": "none"
        }))
    };
    assert!(Redactor::from_json(&nested(15)).is_ok());
    assert_err(Redactor::from_json(&nested(16)), ErrorCode::InvalidSpec);
}

// --- the key matcher ------------------------------------------------------

#[test]
fn key_matcher_defaults_to_segment_matching() {
    let matcher = matcher(json!({"keys": ["authorization", "token", "api.key"]}));
    assert!(matcher.is_sensitive("http.request.header.authorization"));
    assert!(matcher.is_sensitive("auth_token"));
    assert!(!matcher.is_sensitive("tokenizer.version"));
    assert_eq!(
        matcher.matching_key("x.api.key.v1"),
        Some("api.key".to_owned())
    );
    assert_eq!(matcher.matching_key("nope"), None);
}

#[test]
fn key_matcher_modes_separators_and_case_are_configurable() {
    let exact = matcher(json!({"keys": ["token"], "match_mode": "exact"}));
    assert!(exact.is_sensitive("token"));
    assert!(exact.is_sensitive("TOKEN"));
    assert!(!exact.is_sensitive("x.token"));

    let sensitive = matcher(json!({
        "keys": ["token"], "match_mode": "exact", "case_insensitive": false
    }));
    assert!(!sensitive.is_sensitive("TOKEN"));

    let substring = matcher(json!({"keys": ["token"], "match_mode": "substring"}));
    assert!(substring.is_sensitive("tokenizer"));
    assert_eq!(
        substring.matching_key("my-token-here"),
        Some("token".to_owned())
    );

    let with_exact = matcher(json!({
        "keys": ["token"], "match_mode": "substring", "exact_keys": ["authorization"]
    }));
    assert_eq!(
        with_exact.matching_key("authorization"),
        Some("authorization".to_owned())
    );

    let custom = matcher(json!({
        "keys": ["secret"], "match_mode": "segment", "separators": "/"
    }));
    assert!(custom.is_sensitive("config/secret"));
    assert!(!custom.is_sensitive("config.secret"));
}

#[test]
fn key_matcher_folds_case_over_unicode_when_asked() {
    // The ASCII default folds `A-Z` only, so a non-ASCII case partner misses.
    let ascii = matcher(json!({"keys": ["passwd"]}));
    assert!(!ascii.is_sensitive("x.paſswd"));
    assert_eq!(ascii.matching_key("x.PASSWD"), Some("passwd".to_owned()));
    let explicit_ascii = matcher(json!({"keys": ["passwd"], "case_fold": "ascii"}));
    assert!(!explicit_ascii.is_sensitive("x.paſswd"));

    // `ſ`->`s`, `K`->`k`, `İ`/`ı`->`i`: every non-ASCII partner is a simple fold,
    // so both spellings in the pair match a registration written with either.
    let unicode = matcher(json!({"keys": ["passwd"], "case_fold": "unicode"}));
    for key in ["x.passwd", "x.paſswd", "PAſSWD"] {
        assert_eq!(
            unicode.matching_key(key),
            Some("passwd".to_owned()),
            "{key}"
        );
    }
    let kelvin = matcher(json!({"keys": ["api_key"], "case_fold": "unicode"}));
    assert_eq!(kelvin.matching_key("api_Key"), Some("api_key".to_owned()));
    assert_eq!(kelvin.matching_key("APı_KEY"), Some("api_key".to_owned()));

    // Non-ASCII scripts fold the same way, final sigma included.
    let cyrillic = matcher(json!({"keys": ["пароль"], "case_fold": "unicode"}));
    assert_eq!(cyrillic.matching_key("ПАРОЛЬ"), Some("пароль".to_owned()));
    let greek = matcher(json!({"keys": ["κωδικος"], "case_fold": "unicode"}));
    assert_eq!(greek.matching_key("ΚΩΔΙΚΟΣ"), Some("κωδικος".to_owned()));

    // The fold applies to every mode: whole keys, and substrings of them.
    let exact = matcher(json!({
        "keys": ["admİn"], "match_mode": "exact", "case_fold": "unicode"
    }));
    assert_eq!(exact.matching_key("ADMİN"), Some("admİn".to_owned()));
    assert!(!exact.is_sensitive("x.admİn"));
    let substring = matcher(json!({
        "keys": ["KEY"], "match_mode": "substring", "case_fold": "unicode"
    }));
    assert_eq!(substring.matching_key("monkey"), Some("KEY".to_owned()));

    // `exact_keys` fold too, and stay whole-input literals.
    let with_exact = matcher(json!({
        "keys": [], "exact_keys": ["İD"], "case_fold": "unicode"
    }));
    assert_eq!(with_exact.matching_key("ID"), Some("İD".to_owned()));
    assert!(!with_exact.is_sensitive("x.ID"));

    // Simple folding only: no `ß`->`ss`, no `ﬁ`->`fi`; `ẞ` folds to `ß`.
    let sharp_s = matcher(json!({"keys": ["ss"], "case_fold": "unicode"}));
    assert!(!sharp_s.is_sensitive("ß"));
    assert!(!sharp_s.is_sensitive("ẞ"));
    let registered = matcher(json!({"keys": ["ß"], "case_fold": "unicode"}));
    assert_eq!(registered.matching_key("ẞ"), Some("ß".to_owned()));
    let ligature = matcher(json!({"keys": ["fi"], "case_fold": "unicode"}));
    assert!(!ligature.is_sensitive("ﬁ"));

    // An explicit ASCII fold is legal alongside case sensitivity where Unicode is not.
    let sensitive_ascii = matcher(json!({
        "keys": ["token"], "match_mode": "exact",
        "case_insensitive": false, "case_fold": "ascii"
    }));
    assert!(sensitive_ascii.is_sensitive("token"));
    assert!(!sensitive_ascii.is_sensitive("TOKEN"));
}

#[test]
fn key_matcher_supports_exact_keys_without_pattern_keys() {
    let matcher = matcher(json!({"keys": [], "exact_keys": ["Authorization"]}));
    assert!(matcher.is_sensitive("authorization"));
    assert_eq!(
        matcher.matching_key("AUTHORIZATION"),
        Some("Authorization".to_owned()),
        "the answer keeps the exact key's registration spelling"
    );
    assert!(!matcher.is_sensitive("x.authorization"));
}

#[test]
fn key_matcher_segmentations_are_off_unless_the_spec_asks() {
    let plain = matcher(json!({"keys": ["apikey", "api_key"]}));
    assert_eq!(plain.matching_key("userApiKey"), None);
    assert_eq!(plain.matching_key("x.api-key"), None);

    // `false` is the documented default, so spelling it out changes nothing.
    let explicit = matcher(json!({
        "keys": ["apikey", "api_key"],
        "split_camel_case": false,
        "separator_equivalence": false
    }));
    assert_eq!(explicit.matching_key("userApiKey"), None);
    assert_eq!(explicit.matching_key("x.api-key"), None);
}

#[test]
fn key_matcher_splits_camel_case_boundaries_when_asked() {
    let splitting = matcher(json!({
        "keys": ["api", "token", "http"], "split_camel_case": true
    }));
    assert_eq!(splitting.matching_key("userApiKey"), Some("api".to_owned()));
    assert_eq!(splitting.matching_key("v2Token"), Some("token".to_owned()));
    assert_eq!(
        splitting.matching_key("parseHTTPResponse"),
        Some("http".to_owned())
    );
    // A boundary exists only where a camelCase transition does.
    assert_eq!(splitting.matching_key("userapikey"), None);

    // Camel boundaries can be the only segmentation, which is what lifts the
    // non-empty `separators` requirement.
    let camel_only = matcher(json!({
        "keys": ["api"], "separators": "", "split_camel_case": true
    }));
    assert_eq!(
        camel_only.matching_key("userApiKey"),
        Some("api".to_owned())
    );
    assert_eq!(camel_only.matching_key("user_api_key"), None);
}

#[test]
fn key_matcher_folds_every_separator_spelling_when_asked() {
    let equivalent = matcher(json!({"keys": ["api_key"], "separator_equivalence": true}));
    for key in ["x_api_key", "x-api-key", "x.api.key", "x-api.key"] {
        assert_eq!(
            equivalent.matching_key(key),
            Some("api_key".to_owned()),
            "{key}"
        );
    }
    // Equivalence is a positional fold, never a collapse.
    assert_eq!(equivalent.matching_key("xapikey"), None);
    assert_eq!(equivalent.matching_key("x-api--key"), None);

    // A spelling literally present in the key wins the tie, so the answer names
    // the entry the caller actually wrote there.
    let both_spellings = matcher(json!({
        "keys": ["api_key", "api-key"], "separator_equivalence": true
    }));
    assert_eq!(
        both_spellings.matching_key("x.api-key.v1"),
        Some("api-key".to_owned())
    );
    assert_eq!(
        both_spellings.matching_key("x.api_key.v1"),
        Some("api_key".to_owned())
    );
}

#[test]
fn key_matcher_composes_camel_splitting_with_separator_equivalence() {
    let composed = matcher(json!({
        "keys": ["api_key"],
        "split_camel_case": true,
        "separator_equivalence": true
    }));
    for key in [
        "x_api_key",
        "x-api-key",
        "x.api.key",
        "xApiKey",
        "apiKey",
        "x-apiKey",
    ] {
        assert_eq!(
            composed.matching_key(key),
            Some("api_key".to_owned()),
            "{key}"
        );
    }
    assert_eq!(composed.matching_key("xapikey"), None);

    // The camel pass adds candidates; it never discards a first-pass match, so
    // single-word entries keep matching the key as written.
    let single_words = matcher(json!({
        "keys": ["apikey", "oauth"],
        "split_camel_case": true,
        "separator_equivalence": true
    }));
    assert_eq!(
        single_words.matching_key("xApiKey"),
        Some("apikey".to_owned())
    );
    assert_eq!(
        single_words.matching_key("userOAuth"),
        Some("oauth".to_owned())
    );

    // `exact_keys` stay whole-key literals under either flag.
    let with_exact = matcher(json!({
        "keys": ["api_key"],
        "exact_keys": ["Authorization"],
        "split_camel_case": true,
        "separator_equivalence": true
    }));
    assert_eq!(
        with_exact.matching_key("AUTHORIZATION"),
        Some("Authorization".to_owned())
    );
    assert_eq!(with_exact.matching_key("userAuthorization"), None);
}

#[test]
fn key_matcher_specs_fail_closed() {
    assert_err(KeyMatcher::from_json("not json"), ErrorCode::InvalidJson);
    let cases = [
        (
            json!({"keys": ["a"], "match_mode": "nope"}),
            ErrorCode::InvalidRule,
        ),
        (json!({"keys": ["a"], "extra": 1}), ErrorCode::InvalidSpec),
        (json!({"exact_keys": ["a"]}), ErrorCode::InvalidSpec),
        (
            json!({"keys": ["a"], "keys_typo": []}),
            ErrorCode::InvalidSpec,
        ),
        (json!({"keys": "token"}), ErrorCode::InvalidSpec),
        (
            json!({"keys": [], "exact_keys": []}),
            ErrorCode::InvalidSpec,
        ),
        (json!({"keys": [""]}), ErrorCode::InvalidSpec),
        (
            json!({"keys": ["a"], "match_mode": "segment", "separators": ""}),
            ErrorCode::InvalidSpec,
        ),
        (
            json!({"keys": ["a"], "match_mode": "segment", "separators": "é"}),
            ErrorCode::InvalidSpec,
        ),
        (
            json!({"keys": ["a"], "case_insensitive": "yes"}),
            ErrorCode::InvalidSpec,
        ),
        (
            json!({"keys": ["a"], "case_fold": "full"}),
            ErrorCode::InvalidRule,
        ),
        (
            json!({"keys": ["a"], "case_fold": "ASCII"}),
            ErrorCode::InvalidRule,
        ),
        (
            json!({"keys": ["a"], "case_fold": 1}),
            ErrorCode::InvalidSpec,
        ),
        (
            // A Unicode fold needs case-insensitive comparison to mean anything.
            json!({"keys": ["a"], "case_insensitive": false, "case_fold": "unicode"}),
            ErrorCode::InvalidSpec,
        ),
        (
            json!({"keys": ["a"], "split_camel_case": "yes"}),
            ErrorCode::InvalidSpec,
        ),
        (
            json!({"keys": ["a"], "separator_equivalence": 1}),
            ErrorCode::InvalidSpec,
        ),
        (
            // Camel splitting still refuses exact matching.
            json!({"keys": ["a"], "match_mode": "exact", "split_camel_case": true}),
            ErrorCode::InvalidSpec,
        ),
        (
            json!({"keys": ["a"], "match_mode": "substring", "separator_equivalence": true}),
            ErrorCode::InvalidSpec,
        ),
        (
            // Equivalence needs a separator to fold every spelling onto.
            json!({"keys": ["a"], "separators": "", "separator_equivalence": true}),
            ErrorCode::InvalidSpec,
        ),
    ];
    for (spec, expected) in cases {
        assert_err(KeyMatcher::from_json(&spec.to_string()), expected);
    }
}

#[test]
fn key_matcher_rejects_null_for_non_nullable_options() {
    for field in [
        "match_mode",
        "separators",
        "case_insensitive",
        "case_fold",
        "split_camel_case",
        "separator_equivalence",
    ] {
        let spec = json!({"keys": ["token"], field: null});
        assert_err(
            KeyMatcher::from_json(&spec.to_string()),
            ErrorCode::InvalidSpec,
        );
    }

    let nullable = matcher(json!({"keys": ["token"], "exact_keys": null}));
    assert!(nullable.is_sensitive("x.token"));
}

#[test]
fn key_matcher_applies_the_compiled_input_cap() {
    let throwing = limited(json!({"keys": ["token"], "max_input_chars": 5}));
    assert_eq!(throwing.max_input_chars(), Some(5));
    assert_eq!(throwing.on_limit_exceeded(), "throw");
    assert!(throwing.is_sensitive("token").expect("inside the cap"));
    assert_eq!(
        throwing.matching_key("token").expect("inside the cap"),
        Some("token".to_owned())
    );
    assert_err(
        throwing.is_sensitive("x.token"),
        ErrorCode::InputLimitExceeded,
    );
    assert_err(
        throwing.matching_key("x.token"),
        ErrorCode::InputLimitExceeded,
    );

    let matching = limited(json!({
        "keys": ["token"], "max_input_chars": 5, "on_limit_exceeded": "match"
    }));
    assert_eq!(matching.on_limit_exceeded(), "match");
    assert!(
        matching.is_sensitive("x.token").expect("fails closed"),
        "a key nobody could examine is treated as sensitive"
    );
    assert_err(
        matching.matching_key("x.token"),
        ErrorCode::InputLimitExceeded,
    );

    // The cap counts Unicode scalars: an astral pair is one.
    let two = limited(json!({"keys": ["token"], "max_input_chars": 2}));
    assert!(
        !two.is_sensitive("\u{1f389}\u{1f389}")
            .expect("two scalars fit")
    );
    assert_err(
        two.is_sensitive("ab\u{1f389}"),
        ErrorCode::InputLimitExceeded,
    );

    // The portable cap's upper endpoint is accepted without narrowing.
    let largest = limited(json!({"keys": ["token"], "max_input_chars": u32::MAX}));
    assert_eq!(largest.max_input_chars(), Some(u32::MAX));
    assert!(largest.is_sensitive("token").expect("inside the cap"));

    // An absent or explicitly `null` limit is unbounded.
    for spec in [
        json!({"keys": ["token"]}),
        json!({"keys": ["token"], "max_input_chars": null, "on_limit_exceeded": null}),
    ] {
        let unbounded = limited(spec);
        assert_eq!(unbounded.max_input_chars(), None);
        assert_eq!(unbounded.on_limit_exceeded(), "throw");
        assert!(unbounded.is_sensitive("x.token").expect("unbounded"));
    }
}

#[test]
fn key_matcher_refuses_an_invalid_limit_spec() {
    for spec in [
        json!({"keys": ["token"], "on_limit_exceeded": "redact"}),
        json!({"keys": ["token"], "max_input_chars": -1}),
        json!({"keys": ["token"], "max_input_chars": 1.5}),
        json!({"keys": ["token"], "max_input_chars": u64::from(u32::MAX) + 1}),
        json!({"keys": ["token"], "max_input_chars": "5"}),
        json!({"keys": ["token"], "on_limit_exceeded": 1}),
    ] {
        assert_err(
            KeyMatcher::from_json(&spec.to_string()),
            ErrorCode::InvalidSpec,
        );
    }
}

/// The refusal kind an expectation spells as `{"refused": "<kind>"}`, or
/// `None` for a value expectation.
fn expectation_refusal(value: &Value) -> Option<&str> {
    value.get("refused").and_then(|kind| kind.as_str())
}

/// The shared cross-surface parity matrix: one canonical JSON document of
/// portable spec documents, query keys, and expected outcomes, consumed
/// unchanged by the Rust core tests, the Python tests, and the built
/// package's JS tests. Each suite maps a document onto its own constructor
/// and asserts the same observable answer; this crate is not a workspace
/// member, so the fixture resolves through the repo root above it.
#[test]
fn key_matcher_matches_the_cross_surface_parity_matrix() {
    let matrix: Value = serde_json::from_str(include_str!("../../tests/key_matcher_parity.json"))
        .expect("the matrix parses");
    for case in matrix["matches"].as_array().expect("match cases") {
        let name = case["name"].as_str().expect("a case name");
        let compiled = KeyMatcher::from_json(&case["spec"].to_string())
            .unwrap_or_else(|error| panic!("parity case {name} refused: {error}"));
        for query in case["queries"].as_array().expect("queries") {
            let key = query["key"].as_str().expect("a query key");
            // `null` is the fixture's spelling of "no match", so a query that
            // omits `match` — or carries a non-string one — would otherwise pass
            // silently as an expectation of no match.
            let expected = query
                .get("match")
                .filter(|value| value.is_null() || value.is_string())
                .unwrap_or_else(|| {
                    panic!("parity case {name}: query {key:?} needs a string or null \"match\"")
                })
                .as_str();
            assert_eq!(
                compiled.matching_key(key).expect("a query inside the cap"),
                expected.map(str::to_owned),
                "parity case {name}: matching_key({key:?})"
            );
            assert_eq!(
                compiled.is_sensitive(key).expect("a query inside the cap"),
                expected.is_some(),
                "parity case {name}: is_sensitive({key:?})"
            );
        }
    }
    for case in matrix["limits"].as_array().expect("limit cases") {
        let name = case["name"].as_str().expect("a case name");
        let compiled = KeyMatcher::from_json(&case["spec"].to_string())
            .unwrap_or_else(|error| panic!("parity case {name} refused: {error}"));
        for query in case["queries"].as_array().expect("queries") {
            let key = query["key"].as_str().expect("a query key");
            let matching = &query["matching_key"];
            match expectation_refusal(matching) {
                Some(kind) => assert_eq!(
                    compiled
                        .matching_key(key)
                        .expect_err("matching_key past the cap refuses")
                        .code()
                        .as_str(),
                    kind,
                    "parity case {name}: matching_key({key:?}) expects {kind}"
                ),
                None => assert_eq!(
                    compiled.matching_key(key).unwrap_or_else(|error| panic!(
                        "parity case {name}: matching_key({key:?}) refused: {error}"
                    )),
                    matching.as_str().map(str::to_owned),
                    "parity case {name}: matching_key({key:?})"
                ),
            }
            let sensitive = &query["is_sensitive"];
            match expectation_refusal(sensitive) {
                Some(kind) => assert_eq!(
                    compiled
                        .is_sensitive(key)
                        .expect_err("is_sensitive past the cap refuses")
                        .code()
                        .as_str(),
                    kind,
                    "parity case {name}: is_sensitive({key:?}) expects {kind}"
                ),
                None => assert_eq!(
                    compiled.is_sensitive(key).unwrap_or_else(|error| panic!(
                        "parity case {name}: is_sensitive({key:?}) refused: {error}"
                    )),
                    sensitive.as_bool().expect("a bool expectation"),
                    "parity case {name}: is_sensitive({key:?})"
                ),
            }
        }
    }
    for case in matrix["refusals"].as_array().expect("refusal cases") {
        assert_err(
            KeyMatcher::from_json(&case["spec"].to_string()),
            ErrorCode::InvalidSpec,
        );
    }
}

/// The redactor-level options a parity case may carry. Every surface reads the
/// same portable keys, so a case that configures one exercises it everywhere.
const PARITY_OPTION_KEYS: [&str; 6] = [
    "max_rounds",
    "max_spans",
    "max_input_chars",
    "on_limit_exceeded",
    "overflow_replacement",
    "default_replace",
];

/// One parity case as the portable redactor document every surface compiles.
fn parity_document(case: &Value) -> String {
    let mut document = json!({ "rules": case["rules"] });
    let Value::Object(map) = &mut document else {
        unreachable!("a JSON object literal is an object")
    };
    for key in PARITY_OPTION_KEYS {
        if let Some(value) = case.get(key) {
            map.insert(key.to_owned(), value.clone());
        }
    }
    document.to_string()
}

/// The wire code a parity case names.
fn parity_error_code(name: &str) -> ErrorCode {
    match name {
        "invalid_spec" => ErrorCode::InvalidSpec,
        "invalid_rule" => ErrorCode::InvalidRule,
        "span_limit_exceeded" => ErrorCode::SpanLimitExceeded,
        "input_limit_exceeded" => ErrorCode::InputLimitExceeded,
        "round_limit_exceeded" => ErrorCode::RoundLimitExceeded,
        other => panic!("parity case names an unknown error code {other:?}"),
    }
}

/// Convert a Unicode-scalar offset into the UTF-16 code-unit offset JS uses.
fn utf16_offset(text: &str, codepoint: usize) -> usize {
    text.chars().take(codepoint).map(char::len_utf16).sum()
}

/// Translate a parity case's canonical scalar-coordinate spans into the
/// UTF-16 span shape the WASM/JS surfaces answer with.
fn expected_utf16_spans(value: &Value, text: &str) -> Value {
    Value::Array(
        value
            .as_array()
            .expect("a span list")
            .iter()
            .map(|span| {
                let start = span["start"].as_u64().expect("a span start") as usize;
                let end = span["end"].as_u64().expect("a span end") as usize;
                let mut span = span.clone();
                let object = span.as_object_mut().expect("a span object");
                object.insert("start".to_owned(), json!(utf16_offset(text, start)));
                object.insert("end".to_owned(), json!(utf16_offset(text, end)));
                span
            })
            .collect(),
    )
}

fn assert_utf16_span_slices(text: &str, spans: &Value, slices: &Value, context: &str) {
    let spans = spans.as_array().expect("a span list");
    let slices = slices.as_array().expect("a slice list");
    assert_eq!(spans.len(), slices.len(), "{context}: slice count");
    for (index, (span, slice)) in spans.iter().zip(slices).enumerate() {
        let start = span["start"].as_u64().expect("a span start") as usize;
        let end = span["end"].as_u64().expect("a span end") as usize;
        assert_eq!(
            js_slice(text, start, end),
            slice.as_str().expect("a slice string"),
            "{context} span {index}"
        );
    }
}

/// The shared cross-surface rule matrix: one portable rule sequence per case
/// plus the text it must scrub, the redactor-level options the case carries,
/// and, for a combined pipeline, the wider scan expectations (`spans`,
/// `report_counts`, `contains`, `labels`, and the folded set). A case may
/// instead expect a runtime refusal (`runtime_error`, or `report_error` for the
/// methods that can never answer a fail-closed value).
/// Consumed unchanged by the Rust core tests, the Python tests, and the built
/// package's JS tests.
#[test]
fn rules_match_the_cross_surface_parity_matrix() {
    let matrix: Value = serde_json::from_str(RULE_PARITY_JSON).expect("the matrix parses");
    for case in matrix["cases"].as_array().expect("match cases") {
        let name = case["name"].as_str().expect("a case name");
        let redactor = Redactor::from_json(&parity_document(case))
            .unwrap_or_else(|error| panic!("parity case {name} refused: {error}"));
        let text = case["text"].as_str().expect("a text");
        let mode = case["fold_mode"].as_str().unwrap_or("ascii_printable");
        if let Some(code) = case["runtime_error"].as_str() {
            let expected = parity_error_code(code);
            for (method, refused) in [
                ("scrub", redactor.scrub(text).map(|_| ())),
                (
                    "scrub_folded",
                    redactor
                        .scrub_folded(text, Some(mode), None, None, &[])
                        .map(|_| ()),
                ),
                ("scrub_report", redactor.scrub_report_json(text).map(|_| ())),
                (
                    "find_spans",
                    redactor.find_spans_json(text, true).map(|_| ()),
                ),
                (
                    "find_spans_folded",
                    redactor
                        .find_spans_folded_json(text, Some(mode), None, None, true, &[])
                        .map(|_| ()),
                ),
            ] {
                let error = refused
                    .err()
                    .unwrap_or_else(|| panic!("parity case {name}: {method} answered"));
                assert_eq!(
                    error.code(),
                    expected,
                    "parity case {name}: {method}: {}",
                    error.message()
                );
            }
            continue;
        }
        assert_eq!(
            redactor.scrub(text).expect("the scan runs"),
            case["scrub"].as_str().expect("an expected output"),
            "parity case {name}"
        );
        if let Some(code) = case["report_error"].as_str() {
            if let Some(expected) = case.get("scrub_folded") {
                assert_eq!(
                    redactor
                        .scrub_folded(text, Some(mode), None, None, &[])
                        .expect("the policy answers"),
                    expected.as_str().expect("an expected folded output"),
                    "parity case {name}: scrub_folded"
                );
            }
            let expected = parity_error_code(code);
            for (method, refused) in [
                ("scrub_report", redactor.scrub_report_json(text).map(|_| ())),
                (
                    "find_spans",
                    redactor.find_spans_json(text, true).map(|_| ()),
                ),
                (
                    "find_spans_folded",
                    redactor
                        .find_spans_folded_json(text, Some(mode), None, None, true, &[])
                        .map(|_| ()),
                ),
            ] {
                let error = refused
                    .err()
                    .unwrap_or_else(|| panic!("parity case {name}: {method} answered"));
                assert_eq!(
                    error.code(),
                    expected,
                    "parity case {name}: {method}: {}",
                    error.message()
                );
            }
            continue;
        }
        // A combined case carries the wider scan expectations; each one is
        // asserted when present, so a surface that wires only the plain scrub
        // cannot pass the document.
        if let Some(expected) = case.get("contains") {
            assert_eq!(
                redactor.contains(text).expect("the scan runs"),
                expected.as_bool().expect("a contains flag"),
                "parity case {name}: contains"
            );
        }
        if let Some(expected) = case.get("spans") {
            let found = parse_json(&redactor.find_spans_json(text, true).expect("the scan runs"));
            assert_eq!(
                &found,
                &expected_utf16_spans(expected, text),
                "parity case {name}: find_spans"
            );
            if let Some(slices) = case.get("span_slices") {
                assert_utf16_span_slices(
                    text,
                    &found,
                    slices,
                    &format!("parity case {name}: span slices"),
                );
            }
        }
        if let Some(expected) = case.get("labels") {
            assert_eq!(
                &parse_json(&redactor.matched_labels_json(text).expect("the scan runs")),
                expected,
                "parity case {name}: matched_labels"
            );
        }
        if let Some(counts) = case.get("report_counts") {
            let report = parse_json(&redactor.scrub_report_json(text).expect("the scan runs"));
            assert_eq!(
                report["text"], case["scrub"],
                "parity case {name}: report text"
            );
            assert_eq!(
                report["spans"],
                expected_utf16_spans(&case["spans"], text),
                "parity case {name}: report spans"
            );
            assert_eq!(
                &report["counts"], counts,
                "parity case {name}: report counts"
            );
            if let Some(slices) = case.get("span_slices") {
                assert_utf16_span_slices(
                    text,
                    &report["spans"],
                    slices,
                    &format!("parity case {name}: report span slices"),
                );
            }
        }
        if let Some(expected) = case.get("scrub_folded") {
            assert_eq!(
                redactor
                    .scrub_folded(text, Some(mode), None, None, &[])
                    .expect("the scan runs"),
                expected.as_str().expect("an expected output"),
                "parity case {name}: scrub_folded"
            );
            assert_eq!(
                redactor
                    .contains_folded(text, Some(mode), None, None, &[])
                    .expect("the scan runs"),
                case["contains_folded"]
                    .as_bool()
                    .expect("a contains_folded flag"),
                "parity case {name}: contains_folded"
            );
            let folded_spans = parse_json(
                &redactor
                    .find_spans_folded_json(text, Some(mode), None, None, true, &[])
                    .expect("the scan runs"),
            );
            assert_eq!(
                &folded_spans,
                &expected_utf16_spans(&case["spans_folded"], text),
                "parity case {name}: find_spans_folded"
            );
            if let Some(slices) = case.get("spans_folded_slices") {
                assert_utf16_span_slices(
                    text,
                    &folded_spans,
                    slices,
                    &format!("parity case {name}: find_spans_folded slices"),
                );
            }
            if let Some(expected) = case.get("labels_folded") {
                assert_eq!(
                    &parse_json(
                        &redactor
                            .matched_labels_folded_json(text, Some(mode), None, None, &[])
                            .expect("the scan runs")
                    ),
                    expected,
                    "parity case {name}: matched_labels_folded"
                );
            }
        }
    }
    for case in matrix["refusals"].as_array().expect("refusal cases") {
        let name = case["name"].as_str().expect("a case name");
        let code = case["refusal_code"]
            .as_str()
            .map(parity_error_code)
            .unwrap_or(ErrorCode::InvalidSpec);
        let refused = Redactor::from_json(&parity_document(case));
        assert!(
            matches!(refused, Err(error) if error.code() == code),
            "parity refusal {name} was accepted or refused for another reason"
        );
    }
}

#[test]
fn rule_allowlists_apply_and_refuse_an_explicit_null() {
    // Every rule kind carries the exemption list, and the flag that folds it
    // is the one boolean whose `null` is a config error rather than a default.
    let redactor = compiled(json!({
        "rules": [
            {
                "kind": "kv",
                "name": "kv",
                "keys": ["password"],
                "allow_exact": ["HUNTER2"],
                "allow_case_insensitive": true,
            },
            {
                "kind": "builtin",
                "name": "bearer",
                "builtin": "log:bare_bearer",
                "allow_prefixes": ["trusted-"],
            },
        ]
    }));
    assert_eq!(
        redactor
            .scrub("password=hunter2&password=other")
            .expect("the scan runs"),
        "password=hunter2&password=***"
    );
    assert_eq!(
        redactor
            .scrub("Bearer trusted-token-1234567890")
            .expect("the scan runs"),
        "Bearer trusted-token-1234567890"
    );

    assert_err(
        Redactor::from_json(
            &json!({
                "rules": [
                    {
                        "kind": "kv",
                        "name": "kv",
                        "keys": ["password"],
                        "allow_case_insensitive": null,
                    }
                ]
            })
            .to_string(),
        ),
        ErrorCode::InvalidSpec,
    );
}

#[test]
fn folded_prefix_exemption_survives_cross_lane_nested_matches() {
    let redactor = compiled(json!({"rules": [{
        "kind": "builtin",
        "name": "all",
        "builtin": "log:all",
        "allow_prefixes": ["access_token=tok1"]
    }]}));
    let mode = Some("nfkc_default_ignorable");
    for text in [
        "\u{200b}x-api-key: access_token=tok1, k2",
        "x-api-\u{200b}key: access_token=tok1, k2",
    ] {
        let start = text.find("k2").expect("the list tail is present");
        let utf16_start = text[..start].encode_utf16().count();
        let expected = format!("{}***", &text[..start]);
        let out = redactor
            .scrub_folded(text, mode, None, None, &[])
            .expect("the folded scrub runs");
        assert_eq!(out, expected);
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, None, None, &[])
                .expect("the fixed-point scrub runs"),
            expected
        );
        assert_eq!(
            spans(&parse_json(
                &redactor
                    .find_spans_folded_json(text, mode, None, None, false, &[])
                    .expect("the unresolved folded spans run")
            )),
            vec![(utf16_start, utf16_start + 2, "all".to_owned())]
        );
        assert!(
            redactor
                .contains_folded(text, mode, None, None, &[])
                .expect("the folded predicate runs")
        );
        assert_eq!(
            parse_json(
                &redactor
                    .matched_labels_folded_json(text, mode, None, None, &[])
                    .expect("the folded labels run")
            ),
            json!(["all"])
        );
    }
}

#[test]
fn folded_short_match_does_not_prove_anchor_value_coverage() {
    let redactor = compiled(json!({"rules": [
        {"kind": "builtin", "name": "cookie", "builtin": "log:cookie_headers"},
        {
            "kind": "builtin",
            "name": "keys",
            "builtin": "log:api_key_headers",
            "allow_exact": ["sk-SECRET123"]
        },
        {"kind": "literals", "name": "prefix", "literals": ["sk-"]}
    ]}));
    let text = "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123";
    let mode = Some("nfkc_default_ignorable");

    assert_eq!(
        redactor.scrub(text).expect("the raw scrub runs"),
        "Cookie: ***"
    );
    let out = redactor
        .scrub_folded(text, mode, None, None, &[])
        .expect("the folded scrub runs");
    assert_eq!(out, "Cookie: ***");
    assert!(!out.contains("SECRET123"));
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, None, None, &[])
            .expect("the fixed-point scrub runs"),
        out
    );
    assert_eq!(
        redactor
            .find_spans_folded_json(text, mode, None, None, true, &[])
            .expect("the resolved folded spans run"),
        redactor
            .find_spans_json(text, true)
            .expect("the raw spans run")
    );
    assert_eq!(
        redactor
            .find_spans_folded_json(text, mode, None, None, false, &[])
            .expect("the unresolved folded spans run"),
        redactor
            .find_spans_json(text, false)
            .expect("the unresolved raw spans run")
    );
    assert!(
        redactor
            .contains_folded(text, mode, None, None, &[])
            .expect("the folded predicate runs")
    );
    let folded_labels = parse_json(
        &redactor
            .matched_labels_folded_json(text, mode, None, None, &[])
            .expect("the folded labels run"),
    );
    let raw_labels = parse_json(
        &redactor
            .matched_labels_json(text)
            .expect("the raw labels run"),
    );
    assert_eq!(folded_labels, raw_labels);
}

#[test]
fn folded_anchor_reconciliation_preserves_monotonic_redaction() {
    let redactor = compiled(json!({
        "rules": [{"kind": "builtin", "name": "all", "builtin": "log:all"}]
    }));
    let mode = Some("nfkc_default_ignorable");
    for (text, expected) in [
        ("Cookie: a=1 Cookie: sid=secret\u{200b}", "Cookie: ***"),
        (
            "Authorization: \"a=1 x-api-key: secret\u{200b}\"",
            "Authorization: \"***\"",
        ),
        ("x-api-key: Cookie: \"sid=tok1\"\u{200b}", "x-api-key: ***"),
        (
            r#"["access_token=\"ZK9SECRET\"", {"next": "safe"}]"#,
            r#"["access_token=\"***\"", {"next": "safe"}]"#,
        ),
    ] {
        let raw = redactor.scrub(text).expect("the raw scrub runs");
        let folded = redactor
            .scrub_folded(text, mode, None, None, &[])
            .expect("the folded scrub runs");
        assert_eq!(raw, expected, "{text:?}");
        assert_eq!(folded, expected, "{text:?} folded");
        assert_eq!(
            redactor
                .scrub_folded(&folded, mode, None, None, &[])
                .expect("the fixed-point folded scrub runs"),
            expected,
            "{text:?} folded fixed point"
        );
        assert_eq!(
            redactor
                .find_spans_folded_json(text, mode, None, None, true, &[])
                .expect("the folded spans run"),
            redactor
                .find_spans_json(text, true)
                .expect("the raw spans run"),
            "{text:?} spans"
        );
    }
}

// --- multi-stage folded monotonicity --------------------------------------

/// Assert one folded scrub masks every named secret, lands on its exact
/// expected bytes, fires the predicate, and is its own one-call fixed point.
fn assert_folded_masks(
    redactor: &Redactor,
    text: &str,
    mode: Option<&str>,
    expected: &str,
    secrets: &[&str],
) {
    let out = redactor
        .scrub_folded(text, mode, None, None, &[])
        .unwrap_or_else(|error| {
            panic!(
                "the folded scrub failed on {text:?} in {mode:?}: {}",
                error.to_json()
            )
        });
    assert_eq!(out, expected, "{text:?} in {mode:?}");
    for secret in secrets {
        assert!(
            !out.contains(secret),
            "{secret:?} leaked on {text:?} in {mode:?}: {out:?}"
        );
    }
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, None, None, &[])
            .expect("the fixed-point scan runs"),
        out,
        "{text:?} in {mode:?} is not a one-call fixed point"
    );
    assert!(
        redactor
            .contains_folded(text, mode, None, None, &[])
            .expect("the fire predicate runs"),
        "{text:?} in {mode:?} did not fire"
    );
}

#[test]
fn folded_multistage_spans_track_utf16_astral_and_lone_surrogate_offsets() {
    let case1 = compiled(parity_rules("folded-monotonic-multistage-oauth-then-kv"));
    let astral = "\u{1F510}access_token: tok123\npassword: pwd123";
    assert_folded_masks(
        &case1,
        astral,
        None,
        "\u{1F510}access_token: ***",
        &["tok123", "pwd123"],
    );
    assert_eq!(
        spans(&parse_json(
            &case1
                .find_spans_folded_json(astral, None, None, None, true, &[])
                .expect("the resolved spans run")
        )),
        vec![
            (16, 32, "oauth".to_owned()),
            (16, 39, "password_kv".to_owned())
        ]
    );
    assert_eq!(js_slice(astral, 16, 32), "tok123\npassword:");
    assert_eq!(
        spans(&parse_json(
            &case1
                .find_spans_folded_json(astral, None, None, None, false, &[])
                .expect("the unresolved spans run")
        )),
        vec![
            (16, 32, "oauth".to_owned()),
            (16, 22, "oauth".to_owned()),
            (23, 39, "password_kv".to_owned())
        ]
    );

    let between = "access_token: tok123\u{1F510}\npassword: pwd123";
    assert_folded_masks(
        &case1,
        between,
        None,
        "access_token: ***",
        &["tok123", "pwd123"],
    );
    assert_eq!(
        spans(&parse_json(
            &case1
                .find_spans_folded_json(between, None, None, None, true, &[])
                .expect("the resolved astral-between spans run")
        )),
        vec![
            (14, 32, "oauth".to_owned()),
            (14, 39, "password_kv".to_owned())
        ]
    );
    assert_eq!(js_slice(between, 14, 32), "tok123\u{1F510}\npassword:");
    assert_eq!(js_slice(between, 14, 22), "tok123\u{1F510}");
    assert_eq!(
        spans(&parse_json(
            &case1
                .find_spans_folded_json(between, None, None, None, false, &[])
                .expect("the unresolved astral-between spans run")
        )),
        vec![
            (14, 32, "oauth".to_owned()),
            (14, 22, "oauth".to_owned()),
            (23, 39, "password_kv".to_owned())
        ]
    );

    let split = "access_token: tok\u{FFFD}123\npassword: pwd123";
    for mode in [None, Some("renderless"), Some("nfkc_renderless")] {
        let out = case1
            .scrub_folded(split, mode, None, None, &[17])
            .expect("the masked folded scrub runs");
        assert_eq!(out, "access_token: ***", "{mode:?}");
        assert!(!out.contains("pwd123"), "{mode:?}: {out:?}");
        assert_eq!(
            case1
                .scrub_folded(&out, mode, None, None, &[])
                .expect("the rescan runs"),
            out,
            "{mode:?}"
        );
        assert!(
            case1
                .contains_folded(split, mode, None, None, &[17])
                .expect("the fire predicate runs"),
            "{mode:?}"
        );
    }
    assert_eq!(
        spans(&parse_json(
            &case1
                .find_spans_folded_json(split, Some("renderless"), None, None, true, &[17])
                .expect("the masked spans run")
        )),
        vec![
            (14, 31, "oauth".to_owned()),
            (14, 38, "password_kv".to_owned())
        ]
    );

    let kv = compiled(parity_rules("folded-monotonic-multistage-kv-then-kv"));
    let split_kv = "token: t\u{FFFD}ok123\npassword: pwd123";
    let out = kv
        .scrub_folded(split_kv, Some("renderless"), None, None, &[8])
        .expect("the masked kv scrub runs");
    assert_eq!(out, "token: ***");
    assert_eq!(
        kv.scrub_folded(&out, Some("renderless"), None, None, &[])
            .expect("the rescan runs"),
        out
    );
}

#[test]
fn folded_multistage_budget_does_not_charge_raw_shadow_spans() {
    let mut spec = parity_rules("folded-monotonic-multistage-kv-then-kv");
    spec["max_spans"] = json!(1);
    let merged_budget = compiled(spec);
    let merged_text = "token: tok123\npassword=pwd123";
    let out = merged_budget
        .scrub_folded(merged_text, Some("nfkc_renderless"), None, None, &[])
        .expect("the one merged folded span fits the budget");
    assert_eq!(out, "token: ***");
    assert!(!out.contains("pwd123"));
    assert_eq!(
        merged_budget
            .scrub_folded(&out, Some("nfkc_renderless"), None, None, &[])
            .expect("the rescan runs"),
        out
    );
}

#[test]
fn folded_multistage_unresolved_spans_keep_projected_obligation_geometry() {
    let oauth_case = parity_case("folded-monotonic-multistage-oauth-then-kv");
    let oauth = compiled(json!({"rules": oauth_case["rules"]}));
    let oauth_text = oauth_case["text"].as_str().expect("a text");
    let oauth_mode = oauth_case["fold_mode"].as_str();
    let unresolved = spans(&parse_json(
        &oauth
            .find_spans_folded_json(oauth_text, oauth_mode, None, None, false, &[])
            .expect("the unresolved folded spans run"),
    ));
    assert_eq!(
        unresolved,
        vec![
            (14, 30, "oauth".to_owned()),
            (14, 20, "oauth".to_owned()),
            (21, 37, "password_kv".to_owned())
        ]
    );

    let anchor_case = parity_case("folded-monotonic-replacement-created-anchor-multistage");
    let anchor = compiled(json!({"rules": anchor_case["rules"]}));
    let anchor_text = anchor_case["text"].as_str().expect("a text");
    let anchor_mode = anchor_case["fold_mode"].as_str();
    let unresolved = spans(&parse_json(
        &anchor
            .find_spans_folded_json(anchor_text, anchor_mode, None, None, false, &[])
            .expect("the unresolved folded spans run"),
    ));
    assert!(
        unresolved.iter().all(|(_, _, rule)| rule != "password_kv"),
        "{unresolved:?}"
    );
}
