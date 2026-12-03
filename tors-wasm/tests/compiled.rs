//! Behavioural tests for the compiled `Redactor`/`KeyMatcher` JSON engine over
//! the public `tors_wasm::compiled` API — the same code the WASM handles
//! delegate to, driven without a WASM runtime.
//!
//! The specs are the portable JSON documents a TypeScript caller (or a Python
//! caller's `CompiledRedactor` mapping) hands in, and the assertions read the
//! wire documents the handles return, so a refactor of the internal conversion
//! keeps them honest. Span assertions slice the input the way
//! `String.prototype.slice` does — by UTF-16 code unit.

use serde_json::{Value, json};
use tors_wasm::compiled::{KeyMatcher, Redactor};
use tors_wasm::error::CoreError;

fn compiled(spec: Value) -> Redactor {
    Redactor::from_json(&spec.to_string()).expect("a valid spec")
}

fn matcher(spec: Value) -> KeyMatcher {
    KeyMatcher::from_json(&spec.to_string()).expect("a valid spec")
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

/// `text.slice(start, end)` in JavaScript's UTF-16 code units.
fn js_slice(text: &str, start: usize, end: usize) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    String::from_utf16(&units[start..end]).expect("test spans sit on UTF-16 boundaries")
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

// --- the five rule kinds --------------------------------------------------

#[test]
fn every_rule_kind_compiles_and_scrubs() {
    // builtin: one namespace rule, atomically.
    let builtin = compiled(json!({"rules": [
        {"kind": "builtin", "name": "aws", "builtin": "secret:aws_access_key"}
    ]}));
    assert_eq!(
        builtin
            .scrub("key AKIAIOSFODNN7EXAMPLE end")
            .expect("a scan"),
        "key *** end"
    );

    // prefix: a marker plus a charset-bounded tail.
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

    // segment: a bounded sequence over the custom-charset and boundary
    // mappings (the polymorphic spellings of the schema).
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

    // segment: a nested `repeat` over a run.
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

    // context: a trigger, a separator run, and a value.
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

    // kv: key = value over the default anchors and quote modes, preserving
    // the key.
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
        assert_eq!(
            refused_code(&spec),
            "invalid_spec",
            "an explicitly empty/null quote list must not restore the defaults"
        );
    }
}

// --- replacement policy ---------------------------------------------------

#[test]
fn default_replace_is_inherited_and_a_rule_replace_overrides_it() {
    let inheriting = compiled(json!({
        "rules": [
            {
                "kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
                // The Python builders' spelling for "no replacement": the
                // field is present and null, so inheritance must read it as
                // absent rather than as a literal.
                "replace": null, "label": null, "validator": null
            }
        ],
        "default_replace": "<redacted>"
    }));
    assert_eq!(
        inheriting.scrub("sk-abc12345").expect("a scan"),
        "<redacted>"
    );

    // Every descriptor mode is accepted, and a rule-level replace wins.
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
    assert_eq!(
        overriding.scrub("lt-abc12345").expect("a scan"),
        "gone",
        "a bare string replace is the literal spelling"
    );

    // mask_capture preserves the frame around the captured value.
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
    // Two partial-overlap candidates merge into one fail-closed union, with
    // the higher-priority rule's metadata and one count entry.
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
    let report = json(&overlapping.scrub_report_json(text).expect("a report"));
    assert_eq!(report["counts"], json!({"outer": 1}));
    assert_eq!(spans(&report), vec![(0, 15, "outer".to_owned())]);

    // Four stages run in order, each scanning the previous stage's output.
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
        text,
        "an exactly allowlisted match is skipped"
    );
    assert_eq!(
        eventually_allowed("allow_prefixes", "sk-abc")
            .scrub(text)
            .expect("a scan"),
        text,
        "an allowlisted prefix skips the match"
    );
    assert_eq!(
        eventually_allowed("allow_exact", text)
            .scrub("sk-def67890")
            .expect("a scan"),
        "***",
        "a non-allowlisted match still fires"
    );

    // A validator gates the capture: same shape, different value.
    let validated = compiled(json!({"rules": [{
        "kind": "prefix",
        "name": "id",
        "prefixes": ["id-"],
        "min_tail": 4,
        "tail_charset": "token_dot",
        "validator": "has_digit"
    }]}));
    assert_eq!(validated.scrub("id-ab12").expect("a scan"), "***");
    assert_eq!(
        validated.scrub("id-abcd").expect("a scan"),
        "id-abcd",
        "the validator drops the candidate"
    );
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
    let resolved = json(&redactor.find_spans_json(text, true).expect("a scan"));
    assert_eq!(spans(&resolved), vec![(0, 15, "abc".to_owned())]);
    let raw = json(&redactor.find_spans_json(text, false).expect("a scan"));
    assert_eq!(
        spans(&raw),
        vec![(0, 10, "abc".to_owned()), (5, 15, "bcd".to_owned())],
        "unresolved spans keep the partial overlap"
    );
}

#[test]
fn contains_answers_the_fire_predicate() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    ]}));
    assert!(redactor.contains("x sk-abc12345 y"));
    assert!(!redactor.contains("x y"));
}

#[test]
fn report_and_span_offsets_are_utf16_code_units() {
    // 🔐 (2 code units) é (1) space (1) => the key starts at UTF-16 unit 4.
    let text = "🔐é sk-abc12345 tail";
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4,
         "label": "credential"}
    ]}));

    let report = json(&redactor.scrub_report_json(text).expect("a report"));
    assert_eq!(
        report["text"],
        redactor.scrub(text).expect("the same scan"),
        "the report's text comes from the same pass"
    );
    let reported = spans(&report);
    assert_eq!(reported.len(), 1);
    let (start, end, rule) = &reported[0];
    assert_eq!(rule, "sk");
    assert_eq!(js_slice(text, *start, *end), "sk-abc12345");
    assert_eq!(report["spans"][0]["label"], "credential");
    assert_eq!(report["counts"], json!({"sk": 1}));

    // find_spans reports the same coordinates.
    let found = json(&redactor.find_spans_json(text, true).expect("a scan"));
    assert_eq!(spans(&found), reported);

    // The whole text after the astral scalar shifts by one code unit, which a
    // codepoint coordinate would miss.
    assert_eq!(js_slice(text, 0, 2), "🔐");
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
    // The zero-width space hides the marker from a plain scan; folding it away
    // reveals the secret without rewriting the original bytes.
    let evasive = "x sk-ab\u{200B}c12345 y";
    assert_eq!(redactor.scrub(evasive).expect("a scan"), evasive);
    assert_eq!(
        redactor
            .scrub_folded(evasive, Some("minimal"), None)
            .expect("a folded scan"),
        "x *** y"
    );
    assert_eq!(
        redactor
            .scrub_folded(evasive, None, None)
            .expect("the default mode"),
        "x *** y",
        "the absent mode is the same ascii_printable default as the fold function"
    );
    assert_eq!(
        redactor
            .scrub_folded("plain text", Some("ascii_printable"), None)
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
                .scrub_folded(&text, Some("ascii_printable"), None)
                .expect("a folded scan"),
            "Bearer ***",
            "the lossy fold left a fragment of {value:?}"
        );
    }
}

#[test]
fn scrub_folded_caps_characters_and_refuses_unknown_modes() {
    let redactor = compiled(json!({"rules": [
        {"kind": "prefix", "name": "sk", "prefixes": ["sk-"], "min_tail": 4}
    ]}));
    let text = "a\u{200B}b";
    assert_eq!(
        error_code(redactor.scrub_folded(text, Some("minimal"), Some(1))),
        "char_limit_exceeded",
        "a valid cap the folded output ran past"
    );
    for mode in ["nope", "nfkc_invisible", "MINIMAL"] {
        assert_eq!(
            error_code(redactor.scrub_folded("x", Some(mode), None)),
            "invalid_mode",
            "{mode}"
        );
    }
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
    let one = "sk-abc12345";
    assert_eq!(redactor.scrub(one).expect("within the budget"), "***");
    let two = "sk-abc12345 and sk-def67890";
    assert_eq!(error_code(redactor.scrub(two)), "span_limit_exceeded");
    assert_eq!(
        error_code(redactor.scrub_report_json(two)),
        "span_limit_exceeded"
    );
    assert_eq!(
        error_code(redactor.find_spans_json(two, true)),
        "span_limit_exceeded"
    );
    assert_eq!(
        error_code(redactor.find_spans_json(two, false)),
        "span_limit_exceeded"
    );
    assert_eq!(
        error_code(redactor.scrub_folded(
            "sk-ab\u{200B}c12345 and sk-de\u{200B}f67890",
            Some("ascii_printable"),
            None
        )),
        "span_limit_exceeded"
    );
}

// --- fail-closed specs ----------------------------------------------------

fn rule_spec(rule: Value) -> String {
    json!({"rules": [rule]}).to_string()
}

fn refused_code(spec: &str) -> String {
    error_code(Redactor::from_json(spec))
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
        assert_eq!(refused_code(&spec.to_string()), "invalid_spec", "{spec}");
    }
}

#[test]
fn unknown_vocabulary_and_bad_values_fail_closed() {
    // Unknown named terms are `invalid_rule`.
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
        assert_eq!(refused_code(&spec.to_string()), "invalid_rule", "{spec}");
    }

    // Well-formed JSON that is not a spec this schema accepts.
    let invalid_specs = [
        // Not JSON at all is invalid_json, checked below.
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
        // `rules` is required.
        json!({"salt": "x"}),
    ];
    for spec in invalid_specs {
        assert_eq!(refused_code(&spec.to_string()), "invalid_spec", "{spec}");
    }

    assert_eq!(
        refused_code("not json"),
        "invalid_json",
        "a malformed document is not a spec at all"
    );
    assert_eq!(
        refused_code("[]"),
        "invalid_spec",
        "JSON of the wrong shape is not a spec"
    );
}

#[test]
fn an_empty_rules_array_is_the_identity() {
    let redactor = compiled(json!({"rules": []}));
    assert_eq!(redactor.scrub("unchanged").expect("a scan"), "unchanged");
    assert!(!redactor.contains("unchanged"));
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
fn rule_cap_accepts_256_and_rejects_257() {
    let rule = |index: usize| {
        json!({"kind": "prefix", "name": format!("r{index}"),
               "prefixes": ["sk-"], "min_tail": 1})
    };
    let accepted: Vec<Value> = (0..256).map(rule).collect();
    assert!(Redactor::from_json(&json!({"rules": accepted}).to_string()).is_ok());
    let refused: Vec<Value> = (0..257).map(rule).collect();
    assert_eq!(
        refused_code(&json!({"rules": refused}).to_string()),
        "invalid_spec"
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
    // 15 repeats plus the leaf is 16 segments: the budget allows it.
    assert!(Redactor::from_json(&nested(15)).is_ok());
    // One more exceeds `MAX_SEGMENTS` before the conversion recurses again.
    assert_eq!(refused_code(&nested(16)), "invalid_spec");
}

#[test]
fn the_spec_is_utf16_span_correct_across_multibyte_prefixes() {
    // The same rule and text, with the secret behind ASCII, BMP, and astral
    // text: every span must slice back to the secret.
    let redactor = compiled(json!({"rules": [
        {"kind": "segment", "name": "secret",
         "segments": [{"kind": "literal", "value": "SEC-1234"}],
         "left_boundary": "none", "right_boundary": "none"}
    ]}));
    for prefix in ["", "é ", "日本語 ", "🔐 "] {
        let text = format!("{prefix}SEC-1234 tail");
        let report = json(&redactor.scrub_report_json(&text).expect("a report"));
        let (start, end, _) = spans(&report)[0].clone();
        assert_eq!(js_slice(&text, start, end), "SEC-1234", "{prefix:?}");
    }
}

// --- the key matcher ------------------------------------------------------

const WFA_KEYS: [&str; 14] = [
    "authorization",
    "cookie",
    "password",
    "passwd",
    "secret",
    "token",
    "credential",
    "credentials",
    "session",
    "api.key",
    "api-key",
    "api_key",
    "apikey",
    "email",
];

fn wfa_matcher() -> KeyMatcher {
    matcher(json!({"keys": WFA_KEYS}))
}

#[test]
fn key_matcher_matches_the_wfa_segment_contract() {
    let matcher = wfa_matcher();
    for key in [
        "http.request.header.authorization",
        "http.request.header.token",
        "auth_token",
        "gen_ai.session.id",
        "user.email",
        "x.api-key.v1",
        "x.api_key",
        "x.api.key.v1",
    ] {
        assert!(matcher.is_sensitive(key), "{key}");
    }
    for key in ["tokenizer.version", "x.api", "nope"] {
        assert!(!matcher.is_sensitive(key), "{key}");
    }
    assert_eq!(
        matcher.matching_key("http.request.header.authorization"),
        Some("authorization".to_owned())
    );
    assert_eq!(
        matcher.matching_key("http.request.header.token"),
        Some("token".to_owned())
    );
    assert_eq!(
        matcher.matching_key("auth_token"),
        Some("token".to_owned()),
        "an underscore-separated suffix segment matches"
    );
    assert_eq!(
        matcher.matching_key("x.api-key.v1"),
        Some("api-key".to_owned())
    );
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
    assert!(
        exact.is_sensitive("TOKEN"),
        "case-insensitive is the default"
    );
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

    // exact_keys precede the pattern list and are matched exactly.
    let with_exact = matcher(json!({
        "keys": ["token"], "match_mode": "substring", "exact_keys": ["authorization"]
    }));
    assert_eq!(
        with_exact.matching_key("authorization"),
        Some("authorization".to_owned())
    );

    // Custom separators replace the default `._-`.
    let custom = matcher(json!({
        "keys": ["secret"], "match_mode": "segment", "separators": "/"
    }));
    assert!(custom.is_sensitive("config/secret"));
    assert!(!custom.is_sensitive("config.secret"));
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
fn key_matcher_specs_fail_closed() {
    let refused = |spec: &str| error_code(KeyMatcher::from_json(spec));

    assert_eq!(refused("not json"), "invalid_json");
    assert_eq!(
        refused(&json!({"keys": ["a"], "extra": 1}).to_string()),
        "invalid_spec"
    );
    assert_eq!(
        refused(&json!({"keys": ["a"], "match_mode": "nope"}).to_string()),
        "invalid_rule"
    );
    assert_eq!(
        refused(&json!({"exact_keys": ["a"]}).to_string()),
        "invalid_spec"
    );
    assert_eq!(
        refused(&json!({"keys": ["a"], "keys_typo": []}).to_string()),
        "invalid_spec"
    );
    assert_eq!(
        refused(&json!({"keys": "token"}).to_string()),
        "invalid_spec"
    );
    assert_eq!(
        refused(&json!({"keys": [], "exact_keys": []}).to_string()),
        "invalid_spec"
    );
    assert_eq!(refused(&json!({"keys": [""]}).to_string()), "invalid_spec");
    assert_eq!(
        refused(&json!({"keys": ["a"], "match_mode": "segment", "separators": ""}).to_string()),
        "invalid_spec"
    );
    assert_eq!(
        refused(&json!({"keys": ["a"], "match_mode": "segment", "separators": "é"}).to_string()),
        "invalid_spec"
    );
    assert_eq!(
        refused(&json!({"keys": ["a"], "case_insensitive": "yes"}).to_string()),
        "invalid_spec"
    );
}

#[test]
fn key_matcher_rejects_null_for_non_nullable_options() {
    // Unlike exact_keys, these Python constructor arguments are not Options:
    // an explicit None/null is a wrong-typed value, not the omitted default.
    for field in ["match_mode", "separators", "case_insensitive"] {
        let spec = json!({"keys": ["token"], field: null});
        assert_eq!(
            error_code(KeyMatcher::from_json(&spec.to_string())),
            "invalid_spec",
            "{field} must reject an explicit null"
        );
    }

    let nullable = matcher(json!({"keys": ["token"], "exact_keys": null}));
    assert!(
        nullable.is_sensitive("x.token"),
        "exact_keys is the Python Option and null remains its empty spelling"
    );
}
