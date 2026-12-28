#![cfg(all(feature = "redaction", feature = "fold"))]
//! Deterministic allocation evidence for folded compiled-redactor paths and
//! the auth-header shapes that regressed when `nfkc_renderless` deletes
//! newlines and merges repeated header lines. A test-only `GlobalAlloc`
//! wrapper counts only allocations made on the calling thread while tracking
//! is enabled, so libtest harness and peer-thread allocations never pollute
//! the measurement.

use std::borrow::Cow;

use tors::fold_impl::Mode;
use tors::redactor_impl::{
    BuiltinRule, CompiledRedactor, CompiledRedactorOptions, RuleSpec, RuleSpecKind,
};
use tors::scrub_impl::{RuleSet, scrub_log_text};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::measure_allocations;

const REPEAT_LADDER: [usize; 5] = [200, 400, 800, 1_600, 3_200];
const FOLD_MODE: Mode = Mode::NfkcRenderless;

fn builtin_redactor(spec: &str, max_rounds: usize) -> CompiledRedactor {
    let rule = RuleSpec {
        name: "log_rules".to_owned(),
        label: None,
        priority: 0,
        stage: 0,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace: None,
        kind: RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse(spec).expect("the builtin log rule parses"),
        },
    };
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = max_rounds;
    CompiledRedactor::compile_with_options(vec![rule], options)
        .expect("a built-in log rule compiles")
}

fn fold<'a>(redactor: &CompiledRedactor, text: &'a str) -> Cow<'a, str> {
    redactor
        .scrub_folded(text, FOLD_MODE, false, None)
        .expect("the folded scrub succeeds")
}

#[test]
fn compiled_redactor_no_edit_paths_borrow_without_allocating() {
    let legacy = builtin_redactor("log:auth_headers", 2);
    let strict = builtin_redactor("log:auth_headers_strict", 2);
    let cases: [(&CompiledRedactor, &str); 6] = [
        (&legacy, "Authorization: Bearer ***"),
        (&strict, "Authorization: Bearer ***"),
        (&legacy, "plain log line status=200"),
        (&strict, "plain log line status=200"),
        (&legacy, "Authorization: CustomScheme ***"),
        (&strict, "Authorization: ***"),
    ];
    for (redactor, text) in cases {
        let _ = measure_allocations(|| redactor.scrub(text));
        let (out, stats) = measure_allocations(|| redactor.scrub(text));
        let out = out.expect("the no-edit scrub succeeds");
        assert_eq!(out.as_ref(), text, "scrub changed {text:?}");
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "scrub copied {text:?} on a no-edit path"
        );
        assert_eq!(stats.calls, 0, "scrub allocated on no-edit path {text:?}");
        assert_eq!(
            stats.bytes, 0,
            "scrub allocated bytes on no-edit path {text:?}"
        );

        let _ = measure_allocations(|| fold(redactor, text));
        let (out, stats) = measure_allocations(|| fold(redactor, text));
        assert_eq!(out.as_ref(), text, "scrub_folded changed {text:?}");
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "scrub_folded copied {text:?} on a no-edit path"
        );
        assert_eq!(
            stats.calls, 0,
            "scrub_folded allocated on no-edit path {text:?}"
        );
        assert_eq!(
            stats.bytes, 0,
            "scrub_folded allocated bytes on no-edit path {text:?}"
        );
    }
}

#[test]
fn scrub_log_text_no_edit_paths_allocate_nothing() {
    let cases: [(&str, RuleSet); 4] = [
        ("Authorization: Bearer ***", RuleSet::AUTH_HEADERS),
        ("Authorization: Bearer ***", RuleSet::AUTH_HEADERS_STRICT),
        ("plain log line status=200", RuleSet::AUTH_HEADERS),
        ("plain log line status=200", RuleSet::AUTH_HEADERS_STRICT),
    ];
    for (text, rules) in cases {
        let _ = measure_allocations(|| scrub_log_text(text, rules));
        let (out, stats) = measure_allocations(|| scrub_log_text(text, rules));
        assert_eq!(out.as_ref(), text, "scrub_log_text changed {text:?}");
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "scrub_log_text copied {text:?}"
        );
        assert_eq!(
            stats.calls, 0,
            "scrub_log_text allocated on no-edit path {text:?} under {rules:?}"
        );
        assert_eq!(
            stats.bytes, 0,
            "scrub_log_text allocated bytes on no-edit path {text:?} under {rules:?}"
        );
    }
}

fn assert_linear_allocations(
    label: &str,
    sizes: &[usize],
    build: impl Fn(usize) -> String,
    expected: impl Fn(usize) -> String,
    run: impl for<'a> Fn(&'a str) -> Cow<'a, str>,
) {
    let texts: Vec<String> = sizes.iter().map(|&size| build(size)).collect();
    let _ = measure_allocations(|| run(&texts[0]));
    let mut stats_by_size = Vec::with_capacity(sizes.len());
    for (size, text) in sizes.iter().zip(&texts) {
        let expected = expected(*size);
        let (out, stats) = measure_allocations(|| run(text));
        assert_eq!(
            out.as_ref(),
            expected,
            "{label} output mismatch at {size} repeats"
        );
        // Folded scans allocate a restored fold buffer, origins, and per-rule
        // scan state proportional to the input. The absolute ceiling tracks
        // the measured high-water: 23-byte fully masked unknown-scheme lines
        // measure ~204 bytes per input byte while shorter shapes under
        // `log:all` measure up to ~241 bytes per input byte, about 6% headroom
        // to the 256 cap. The call and byte growth checks below still reject
        // any superlinear rebuild.
        assert!(
            stats.bytes <= 256 * text.len() + 64 * 1024,
            "{label} gross allocation {} bytes exceeds 256*len+64KiB for {} input bytes at {size} repeats",
            stats.bytes,
            text.len()
        );
        stats_by_size.push(stats);
    }
    let calls: Vec<usize> = stats_by_size.iter().map(|stats| stats.calls).collect();
    let bytes: Vec<usize> = stats_by_size.iter().map(|stats| stats.bytes).collect();
    for pair in calls.windows(2) {
        assert!(
            pair[1] <= pair[0].saturating_mul(2).saturating_add(8),
            "{label} allocation count grew faster than linearly: {calls:?}"
        );
    }
    for pair in bytes.windows(2) {
        assert!(
            pair[1] <= pair[0].saturating_mul(3).saturating_add(16 * 1024),
            "{label} gross allocated bytes grew faster than linearly: {bytes:?}"
        );
    }
}

fn auth_lines(count: usize) -> String {
    "Authorization: a key=b\n".repeat(count)
}

fn expected_auth_lines(count: usize) -> String {
    "Authorization: a ***\n".repeat(count)
}

fn expected_folded_auth_lines(count: usize) -> String {
    vec!["Authorization: a ***"; count].join("\n")
}

fn expected_masked_auth_lines(count: usize) -> String {
    "Authorization: ***\n".repeat(count)
}

fn expected_folded_masked_auth_lines(count: usize) -> String {
    // Renderless folding drops the newline boundaries and the strict mask
    // compacts the merged run; the exact folded bytes keep count-1 masked lines.
    vec!["Authorization: ***"; count - 1].join("\n")
}

fn bare_cookie_auth(count: usize) -> String {
    "Authorization: Bearer Cookie: sid=s1 ".repeat(count)
}

fn expected_bare_cookie_auth(count: usize) -> String {
    "Authorization: Bearer *** sid=s1 ".repeat(count)
}

fn alternating_cookie_auth(count: usize) -> String {
    "\"Authorization: Bearer Cookie: sid=s1 \" 'Authorization: Bearer Cookie: sid=s1 ' "
        .repeat(count)
}

fn expected_alternating_cookie_auth(count: usize) -> String {
    "\"Authorization: Bearer *** sid=s1 \" 'Authorization: Bearer *** sid=s1 ' ".repeat(count)
}

fn expected_strict_alternating_cookie_auth(count: usize) -> String {
    "\"Authorization: Bearer ***\" 'Authorization: Bearer ***' ".repeat(count)
}

fn serialized_header_array(count: usize) -> String {
    let elements: Vec<String> = (0..count)
        .map(|index| format!("\"Bearer SECRET{index}\""))
        .collect();
    format!("{{\"authorization\": [{}]}}", elements.join(", "))
}

fn expected_serialized_header_array(count: usize) -> String {
    let elements = vec!["\"Bearer ***\""; count];
    format!("{{\"authorization\": [{}]}}", elements.join(", "))
}

fn quoted_auth_list(count: usize) -> String {
    "Authorization: CustomScheme \"SECRET111\", \"SECRET222\"\n".repeat(count)
}

fn expected_quoted_auth_list(count: usize) -> String {
    "Authorization: CustomScheme ***\n".repeat(count)
}

fn expected_folded_quoted_auth_list(count: usize) -> String {
    vec!["Authorization: CustomScheme ***"; count].join("\n")
}

fn expected_strict_quoted_auth_lines(count: usize) -> String {
    "Authorization: ***\n".repeat(count)
}

fn expected_folded_strict_quoted_auth_lines(count: usize) -> String {
    vec!["Authorization: ***"; count].join("\n")
}

#[test]
fn auth_line_surfaces_allocate_linearly() {
    for (spec, masked_expected) in [
        (
            "log:auth_headers",
            expected_auth_lines as fn(usize) -> String,
        ),
        (
            "log:auth_headers_strict",
            expected_masked_auth_lines as fn(usize) -> String,
        ),
    ] {
        let redactor = builtin_redactor(spec, 2);
        let rules = if spec == "log:auth_headers" {
            RuleSet::AUTH_HEADERS
        } else {
            RuleSet::AUTH_HEADERS_STRICT
        };
        assert_linear_allocations(
            &format!("auth lines under {spec} through raw scrub_log_text"),
            &REPEAT_LADDER,
            auth_lines,
            masked_expected,
            |text| scrub_log_text(text, rules),
        );
        assert_linear_allocations(
            &format!("auth lines under {spec} through CompiledRedactor.scrub"),
            &REPEAT_LADDER,
            auth_lines,
            masked_expected,
            |text| redactor.scrub(text).expect("scrub succeeds"),
        );
        let folded_expected = if spec == "log:auth_headers" {
            expected_folded_auth_lines as fn(usize) -> String
        } else {
            expected_folded_masked_auth_lines
        };
        assert_linear_allocations(
            &format!("auth lines under {spec} through CompiledRedactor.scrub_folded"),
            &REPEAT_LADDER,
            auth_lines,
            folded_expected,
            |text| fold(&redactor, text),
        );
    }
}

#[test]
fn raw_and_compiled_cookie_auth_shapes_allocate_linearly() {
    for (spec, rules) in [
        ("log:auth_headers", RuleSet::AUTH_HEADERS),
        ("log:auth_headers_strict", RuleSet::AUTH_HEADERS_STRICT),
    ] {
        let redactor = builtin_redactor(spec, 2);
        let bare_expected = if spec == "log:auth_headers" {
            expected_bare_cookie_auth as fn(usize) -> String
        } else {
            |_count| "Authorization: Bearer ***".to_owned()
        };
        let alternating_expected = if spec == "log:auth_headers" {
            expected_alternating_cookie_auth as fn(usize) -> String
        } else {
            expected_strict_alternating_cookie_auth
        };
        for (label, build, expected) in [
            (
                "bare cookie/auth",
                bare_cookie_auth as fn(usize) -> String,
                bare_expected,
            ),
            (
                "alternating cookie/auth wrappers",
                alternating_cookie_auth as fn(usize) -> String,
                alternating_expected,
            ),
        ] {
            assert_linear_allocations(
                &format!("raw {label} {spec}"),
                &REPEAT_LADDER,
                build,
                expected,
                |text| scrub_log_text(text, rules),
            );
            assert_linear_allocations(
                &format!("compiled scrub {label} {spec}"),
                &REPEAT_LADDER,
                build,
                expected,
                |text| redactor.scrub(text).expect("scrub succeeds"),
            );
            assert_linear_allocations(
                &format!("compiled folded {label} {spec}"),
                &REPEAT_LADDER,
                build,
                expected,
                |text| fold(&redactor, text),
            );
        }
    }
}

#[test]
fn serialized_arrays_and_quoted_lists_allocate_linearly() {
    for (spec, rules) in [
        ("log:auth_headers", RuleSet::AUTH_HEADERS),
        ("log:auth_headers_strict", RuleSet::AUTH_HEADERS_STRICT),
    ] {
        let redactor = builtin_redactor(spec, 2);
        assert_linear_allocations(
            &format!("raw serialized header arrays {spec}"),
            &REPEAT_LADDER,
            serialized_header_array,
            expected_serialized_header_array,
            |text| scrub_log_text(text, rules),
        );
        assert_linear_allocations(
            &format!("compiled scrub serialized header arrays {spec}"),
            &REPEAT_LADDER,
            serialized_header_array,
            expected_serialized_header_array,
            |text| redactor.scrub(text).expect("scrub succeeds"),
        );
        assert_linear_allocations(
            &format!("compiled folded serialized header arrays {spec}"),
            &REPEAT_LADDER,
            serialized_header_array,
            expected_serialized_header_array,
            |text| fold(&redactor, text),
        );

        let (raw_expected, folded_expected) = if spec == "log:auth_headers" {
            (
                expected_quoted_auth_list as fn(usize) -> String,
                expected_folded_quoted_auth_list as fn(usize) -> String,
            )
        } else {
            (
                expected_strict_quoted_auth_lines as fn(usize) -> String,
                expected_folded_strict_quoted_auth_lines as fn(usize) -> String,
            )
        };
        assert_linear_allocations(
            &format!("raw quoted auth lists {spec}"),
            &REPEAT_LADDER,
            quoted_auth_list,
            raw_expected,
            |text| scrub_log_text(text, rules),
        );
        assert_linear_allocations(
            &format!("compiled scrub quoted auth lists {spec}"),
            &REPEAT_LADDER,
            quoted_auth_list,
            raw_expected,
            |text| redactor.scrub(text).expect("scrub succeeds"),
        );
        assert_linear_allocations(
            &format!("compiled folded quoted auth lists {spec}"),
            &REPEAT_LADDER,
            quoted_auth_list,
            folded_expected,
            |text| fold(&redactor, text),
        );
    }
}

#[test]
fn short_masked_auth_lines_under_all_stay_within_folded_cap() {
    let redactor = builtin_redactor("log:all", 2);
    let lines = 200usize;
    let text = "Authorization: x y=z\n".repeat(lines);
    let expected = vec!["Authorization: ***"; lines].join("\n");
    let _ = measure_allocations(|| fold(&redactor, &text));
    let (out, stats) = measure_allocations(|| fold(&redactor, &text));
    assert_eq!(out.as_ref(), expected);
    assert!(
        stats.bytes <= 256 * text.len() + 64 * 1024,
        "gross allocation {} bytes exceeds the 256 bytes per input byte plus 64 KiB cap for {} input bytes",
        stats.bytes,
        text.len()
    );
}
