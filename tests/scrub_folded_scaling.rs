#![cfg(all(feature = "redaction", feature = "fold"))]
//! Deterministic allocation evidence for folded compiled-redactor paths and
//! the auth-header shapes that regressed when `nfkc_renderless` deletes
//! newlines and merges repeated header lines. A test-only `GlobalAlloc`
//! wrapper counts only allocations made on the calling thread while tracking
//! is enabled, so libtest harness and peer-thread allocations never pollute
//! the measurement.

use std::borrow::Cow;

use tors::fold_impl::{self, Mode};
use tors::redactor_impl::{
    Boundary, BuiltinRule, Charset, CompiledRedactor, CompiledRedactorOptions, RedactTarget,
    Replace, RuleSpec, RuleSpecKind, Seg, SpanInfo, Validator,
};
use tors::scrub_impl::{RuleSet, scrub_log_text};

#[path = "support/counting_alloc.rs"]
mod counting_alloc;

use counting_alloc::{AllocStats, measure_allocations};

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

fn pii_redactor(
    spec: &str,
    allow_exact: Vec<String>,
    replace: Option<Replace>,
    max_rounds: usize,
) -> CompiledRedactor {
    let rule = RuleSpec {
        name: "pii_rule".to_owned(),
        label: None,
        priority: 0,
        stage: 0,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact,
        allow_case_insensitive: false,
        replace,
        kind: RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse(spec).expect("the PII builtin parses"),
        },
    };
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = max_rounds;
    CompiledRedactor::compile_with_options(vec![rule], options).expect("a PII builtin compiles")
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

#[test]
fn compiled_redactor_pii_no_edit_paths_borrow_without_allocating() {
    for spec in ["pii:contact_email", "pii:all"] {
        let redactor = pii_redactor(spec, Vec::new(), None, 2);
        let text = "plain log line status=200";
        let _ = measure_allocations(|| redactor.scrub(text));
        let (out, stats) = measure_allocations(|| redactor.scrub(text));
        let out = out.expect("the no-edit scrub succeeds");
        assert_eq!(out.as_ref(), text, "{spec} scrub changed {text:?}");
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "{spec} scrub copied {text:?}"
        );
        assert_eq!(
            stats.calls, 0,
            "{spec} scrub allocated {} calls on a no-edit path",
            stats.calls
        );
        assert_eq!(
            stats.bytes, 0,
            "{spec} scrub allocated {} bytes on a no-edit path",
            stats.bytes
        );

        let _ = measure_allocations(|| fold(&redactor, text));
        let (out, stats) = measure_allocations(|| fold(&redactor, text));
        assert_eq!(out.as_ref(), text, "{spec} scrub_folded changed {text:?}");
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "{spec} scrub_folded copied {text:?}"
        );
        assert_eq!(
            stats.calls, 0,
            "{spec} scrub_folded allocated {} calls on a no-edit path",
            stats.calls
        );
        assert_eq!(
            stats.bytes, 0,
            "{spec} scrub_folded allocated {} bytes on a no-edit path",
            stats.bytes
        );
    }
}

#[test]
fn compiled_redactor_pii_mutated_fold_no_edit_borrows_without_report_assembly() {
    let redactor = pii_redactor("pii:all", Vec::new(), None, 2);
    let text = "plain\u{200b} log line status=200 ".repeat(400);
    let folded = fold_impl::fold_with_offsets_masked(&text, FOLD_MODE, false, None, true, &[])
        .expect("the fold runs");
    assert!(
        matches!(folded.text, Cow::Owned(_)),
        "fixture must mutate under the fold"
    );
    let _ = measure_allocations(|| {
        fold_impl::fold_with_offsets_masked(&text, FOLD_MODE, false, None, true, &[])
            .expect("the fold runs")
    });
    let (_, baseline) = measure_allocations(|| {
        fold_impl::fold_with_offsets_masked(&text, FOLD_MODE, false, None, true, &[])
            .expect("the fold runs")
    });
    let _ = measure_allocations(|| fold(&redactor, &text));
    let (out, stats) = measure_allocations(|| fold(&redactor, &text));
    assert_eq!(
        out.as_ref(),
        text,
        "mutated-fold no-edit scan changed the input"
    );
    assert!(
        matches!(out, Cow::Borrowed(_)),
        "mutated-fold no-edit scan copied the input"
    );
    assert!(
        stats.calls <= baseline.calls && stats.bytes <= baseline.bytes,
        "mutated-fold no-edit scan allocated {stats:?} beyond fold baseline {baseline:?}"
    );
}

#[test]
fn compiled_redactor_pii_span_scan_allocates_independently_of_match_count() {
    let count = 200usize;
    let keep_key = "AKIAABCDEFGHIJKLMNOP";
    let keep_email = "keep@example.com";

    let single_raw_text = "mail a@b.co ".repeat(count);
    let single_raw_expected = "mail  ".repeat(count);
    let single = pii_redactor("pii:contact_email", Vec::new(), Some(Replace::Drop), 1);
    let _ = measure_allocations(|| single.scrub(&single_raw_text).expect("scrub succeeds"));
    let (out, stats) =
        measure_allocations(|| single.scrub(&single_raw_text).expect("scrub succeeds"));
    assert_eq!(out.as_ref(), single_raw_expected);
    assert!(
        stats.calls < count,
        "single-pass raw PII scan allocated {} calls for {count} matches",
        stats.calls
    );

    let unit = format!("{keep_key} a@b.co 415-555-2671 4111111111111111 {keep_email} ");
    let expected_unit = format!("{keep_key}    {keep_email} ");
    let multi_raw_text = unit.repeat(count);
    let multi_raw_expected = expected_unit.repeat(count);
    let multi = pii_redactor(
        "pii:all",
        vec![keep_key.to_owned(), keep_email.to_owned()],
        Some(Replace::Drop),
        1,
    );
    let _ = measure_allocations(|| multi.scrub(&multi_raw_text).expect("scrub succeeds"));
    let (out, stats) =
        measure_allocations(|| multi.scrub(&multi_raw_text).expect("scrub succeeds"));
    assert_eq!(out.as_ref(), multi_raw_expected);
    assert!(
        stats.calls < 4 * count,
        "multi-pass raw PII scan allocated {} calls for {} matches",
        stats.calls,
        4 * count
    );

    let folded_single_text = "a@b.co \u{ff21} 415-555-2671 ".repeat(count);
    let folded_single_expected = " \u{ff21} 415-555-2671 ".repeat(count);
    assert!(
        matches!(
            fold_impl::fold_with_offsets_masked(
                &folded_single_text,
                FOLD_MODE,
                false,
                None,
                true,
                &[]
            )
            .expect("the fold runs")
            .text,
            Cow::Owned(_)
        ),
        "folded fixture must mutate under the fold"
    );
    let folded_single = pii_redactor("pii:contact_email", Vec::new(), Some(Replace::Drop), 1);
    let _ = measure_allocations(|| fold(&folded_single, &folded_single_text));
    let (out, stats) = measure_allocations(|| fold(&folded_single, &folded_single_text));
    assert_eq!(out.as_ref(), folded_single_expected);
    assert!(
        stats.calls < count,
        "single-pass folded PII scan allocated {} calls for {count} matches",
        stats.calls
    );

    let folded_multi_text = format!("\u{ff21} {unit}").repeat(count);
    let folded_multi_expected = format!("\u{ff21} {expected_unit}").repeat(count);
    assert!(
        matches!(
            fold_impl::fold_with_offsets_masked(
                &folded_multi_text,
                FOLD_MODE,
                false,
                None,
                true,
                &[]
            )
            .expect("the fold runs")
            .text,
            Cow::Owned(_)
        ),
        "folded fixture must mutate under the fold"
    );
    let folded_multi = pii_redactor(
        "pii:all",
        vec![keep_key.to_owned(), keep_email.to_owned()],
        Some(Replace::Drop),
        1,
    );
    let _ = measure_allocations(|| fold(&folded_multi, &folded_multi_text));
    let (out, stats) = measure_allocations(|| fold(&folded_multi, &folded_multi_text));
    assert_eq!(out.as_ref(), folded_multi_expected);
    assert!(
        stats.calls < 4 * count,
        "multi-pass folded PII scan allocated {} calls for {} matches",
        stats.calls,
        4 * count
    );
}

fn compiled_rule_redactor(name: &str, kind: RuleSpecKind) -> CompiledRedactor {
    CompiledRedactor::compile(
        vec![RuleSpec {
            name: name.to_owned(),
            label: None,
            priority: 0,
            stage: 0,
            validator: None,
            allow_prefixes: Vec::new(),
            allow_exact: Vec::new(),
            allow_case_insensitive: false,
            replace: None,
            kind,
        }],
        None,
        None,
    )
    .expect("the custom charset spec compiles")
}

/// Every configuration must produce the same exact output at every input
/// size and allocate no more than the named or small custom reference,
/// proving the configured charset length adds no scan-time work or
/// allocation.
fn assert_charset_configurations_allocate_no_more_than_reference(
    label: &str,
    configs: &[(&'static str, Charset)],
    build: impl Fn(Charset) -> CompiledRedactor,
    texts: &[(String, String)],
) {
    let mut by_size: Vec<Vec<(&'static str, AllocStats)>> = vec![Vec::new(); texts.len()];
    for (name, charset) in configs {
        let redactor = build(charset.clone());
        let mut config_stats = Vec::with_capacity(texts.len());
        for (index, (text, expected)) in texts.iter().enumerate() {
            let _ = measure_allocations(|| redactor.scrub(text).expect("scrub succeeds"));
            let (out, stats) =
                measure_allocations(|| redactor.scrub(text).expect("scrub succeeds"));
            assert_eq!(out.as_ref(), expected, "{label}/{name} output");
            assert!(
                stats.bytes <= 256 * text.len() + 64 * 1024,
                "{label}/{name} gross allocation {} bytes exceeds cap for {} input bytes",
                stats.bytes,
                text.len()
            );
            by_size[index].push((*name, stats));
            config_stats.push(stats);
        }
        for pair in config_stats.windows(2) {
            assert!(
                pair[1].calls <= pair[0].calls.saturating_mul(2).saturating_add(16),
                "{label}/{name} allocation calls grew faster than linearly: {config_stats:?}"
            );
        }
    }
    for size_stats in &by_size {
        let named = size_stats
            .iter()
            .find(|(name, _)| *name == "named")
            .expect("configs include the named reference")
            .1;
        let small = size_stats
            .iter()
            .find(|(name, _)| *name == "small_custom")
            .expect("configs include the small custom reference")
            .1;
        for (name, stats) in size_stats {
            for (reference, want) in [("named", named), ("small_custom", small)] {
                assert!(
                    stats.calls <= want.calls && stats.bytes <= want.bytes,
                    "{label}/{name} allocated {stats:?}, more than {reference} {want:?}"
                );
            }
        }
    }
}

#[test]
fn large_custom_charset_scans_allocate_like_small_and_named_charsets() {
    let configs = [
        ("named", Charset::Token),
        (
            "small_custom",
            Charset::from_chars("ab-").expect("ASCII custom class"),
        ),
        ("large_custom", Charset::Custom("ab-".repeat(1024))),
    ];

    let run_texts: Vec<(String, String)> = [200usize, 400, 800]
        .into_iter()
        .map(|count| ("ab.".repeat(count), "***.".repeat(count)))
        .collect();
    assert_charset_configurations_allocate_no_more_than_reference(
        "run",
        &configs,
        |charset| {
            compiled_rule_redactor(
                "custom_run",
                RuleSpecKind::Segment {
                    segments: vec![Seg::Run {
                        charset,
                        min: 2,
                        max: None,
                        maximal: true,
                        capture: false,
                    }],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            )
        },
        &run_texts,
    );

    let delimited_texts: Vec<(String, String)> = [100usize, 200, 400]
        .into_iter()
        .map(|count| ("k:ab.ab tail ".repeat(count), "k:*** tail ".repeat(count)))
        .collect();
    assert_charset_configurations_allocate_no_more_than_reference(
        "delimited_context",
        &configs,
        |charset| {
            compiled_rule_redactor(
                "custom_delimited",
                RuleSpecKind::Context {
                    phrases: vec!["k".to_owned()],
                    value_segments: vec![Seg::Delimited {
                        delim: b'.',
                        charset,
                        min_parts: 1,
                        max_parts: Some(2),
                        min_part_len: 1,
                        max_part_len: None,
                        trailing_delim: false,
                        capture: false,
                    }],
                    sep_chars: ":".to_owned(),
                    max_sep_bytes: 1,
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                    target: RedactTarget::Value,
                },
            )
        },
        &delimited_texts,
    );
}

/// `rule_count` identical stage-0 `log:all` builtins amplify the raw stage
/// scan cost so a duplicated raw scan exceeds the bounded allocation ceiling,
/// while the populated stage-3 rule keeps divergence tracking active.
fn repeated_log_all_stage_redactor(rule_count: usize, max_rounds: usize) -> CompiledRedactor {
    let mut rules: Vec<RuleSpec> = (0..rule_count)
        .map(|index| RuleSpec {
            name: format!("dup{index}"),
            label: None,
            priority: 0,
            stage: 0,
            validator: None,
            allow_prefixes: Vec::new(),
            allow_exact: Vec::new(),
            allow_case_insensitive: false,
            replace: None,
            kind: RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:all").expect("log:all parses"),
            },
        })
        .collect();
    // A populated later stage keeps divergence tracking active for stage 0.
    rules.push(RuleSpec {
        name: "later".to_owned(),
        label: None,
        priority: 0,
        stage: 3,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace: None,
        kind: RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("log:jwt_tokens").expect("log:jwt_tokens parses"),
        },
    });
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = max_rounds;
    CompiledRedactor::compile_with_options(rules, options).expect("the repeated log rules compile")
}

#[test]
fn folded_divergence_reuses_raw_stage_scan_within_bounded_allocations() {
    let sizes = [25usize, 100, 400];
    let unit = "Authori\u{200b}zation: Bearer abcdef1234567890\n";
    let expected_line = "Authori\u{200b}zation: Bearer ***";
    let texts: Vec<String> = sizes.iter().map(|&count| unit.repeat(count)).collect();
    for max_rounds in [1usize, 2] {
        let redactor = repeated_log_all_stage_redactor(16, max_rounds);
        let _ = redactor.scrub_folded(&texts[0], Mode::NfkcRenderless, false, None);
        let mut stats_by_size = Vec::with_capacity(sizes.len());
        for (&count, text) in sizes.iter().zip(&texts) {
            let expected = vec![expected_line; count].join("\n");
            let (out, stats) = measure_allocations(|| {
                redactor.scrub_folded(text, Mode::NfkcRenderless, false, None)
            });
            let out = out.expect("the folded scrub succeeds");
            assert_eq!(
                out.as_ref(),
                expected.as_str(),
                "folded divergence output mismatch at {count} lines (max_rounds={max_rounds})"
            );
            // Reusing the stage-0 raw lane measures ~696-743 bytes per input
            // byte including the 64 KiB base allowance, while a duplicated raw
            // stage scan measured ~836-910 bytes per input byte. The ceiling
            // rejects a rescanned raw lane while retaining headroom above the
            // single-scan path.
            let ceiling = 750 * text.len() + 64 * 1024;
            assert!(
                stats.bytes <= ceiling,
                "folded divergence allocated {} bytes over the {ceiling}-byte ceiling for {} input bytes at {count} lines (max_rounds={max_rounds})",
                stats.bytes,
                text.len()
            );
            stats_by_size.push(stats);
        }
        let allocated_bytes: Vec<usize> = stats_by_size.iter().map(|stats| stats.bytes).collect();
        for pair in stats_by_size.windows(2) {
            assert!(
                pair[1].bytes <= pair[0].bytes.saturating_mul(5).saturating_add(64 * 1024),
                "folded divergence allocations grew faster than linearly: {allocated_bytes:?}"
            );
        }
    }
}

fn assembled_hot_path_rule(
    name: &str,
    label: Option<&str>,
    stage: u8,
    validator: Option<Validator>,
    replace: Option<Replace>,
    kind: RuleSpecKind,
) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        label: label.map(str::to_owned),
        priority: 0,
        stage,
        validator,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace,
        kind,
    }
}

fn assembled_hot_path_redactor(max_rounds: usize) -> CompiledRedactor {
    let large_charset = Charset::Custom("abc".repeat(4096));
    let rules = vec![
        assembled_hot_path_rule(
            "pii_rule",
            None,
            0,
            None,
            None,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("pii:all").expect("pii:all parses"),
            },
        ),
        assembled_hot_path_rule(
            "custom",
            Some("custom_label"),
            0,
            None,
            Some(Replace::Token(Some("custom".to_owned()))),
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: "x=".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Run {
                        charset: large_charset,
                        min: 4,
                        max: Some(8),
                        maximal: true,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        ),
        assembled_hot_path_rule(
            "npi",
            None,
            0,
            Some(Validator::UsNpiLuhn),
            Some(Replace::Literal("[NPI]".to_owned())),
            RuleSpecKind::Context {
                phrases: vec!["npi".to_owned()],
                value_segments: vec![Seg::Run {
                    charset: Charset::Digits,
                    min: 10,
                    max: Some(10),
                    maximal: false,
                    capture: false,
                }],
                sep_chars: " ".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        ),
        assembled_hot_path_rule(
            "dob",
            None,
            0,
            Some(Validator::CalendarDate),
            Some(Replace::Template("<{rule}:{label}>".to_owned())),
            RuleSpecKind::Context {
                phrases: vec!["dob".to_owned()],
                value_segments: vec![Seg::Run {
                    charset: Charset::from_chars("/0123456789").expect("ASCII custom"),
                    min: 10,
                    max: Some(10),
                    maximal: false,
                    capture: false,
                }],
                sep_chars: " ".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        ),
        assembled_hot_path_rule(
            "auth",
            None,
            0,
            None,
            None,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:auth_headers_strict")
                    .expect("log:auth_headers_strict parses"),
            },
        ),
        assembled_hot_path_rule(
            "apikey",
            None,
            0,
            None,
            None,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:api_key_headers")
                    .expect("log:api_key_headers parses"),
            },
        ),
        assembled_hot_path_rule(
            "seed",
            None,
            1,
            None,
            Some(Replace::Literal(
                "x-api-key: cascade-secret-123456".to_owned(),
            )),
            RuleSpecKind::Literals {
                literals: vec!["PLACEHOLDER".to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        ),
    ];
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = max_rounds;
    CompiledRedactor::compile_with_options(rules, options).expect("the assembled redactor compiles")
}

fn assembled_hot_path_unit() -> &'static str {
    "AKIAABCDEFGHIJKLMNOP a@b.co 4111111111111111 415-555-2671 x=abcabc\n\
     npi 1234567893 npi 1234567890 dob 02/29/2024 dob 02/29/2023\n\
     Authorization: Bearer abcdef123456\n\
     x-api-key: k12345678\n\
     PLACEHOLDER\n\
     Authori\u{200b}zation: Bearer folded123456\n"
}

fn span(start: usize, end: usize, rule: &str, label: &str) -> SpanInfo {
    SpanInfo {
        start,
        end,
        rule: rule.to_owned(),
        label: label.to_owned(),
    }
}

fn tile_spans(base: &[SpanInfo], units: usize, unit_chars: usize) -> Vec<SpanInfo> {
    let mut spans = Vec::with_capacity(base.len() * units);
    for index in 0..units {
        let shift = index * unit_chars;
        spans.extend(base.iter().map(|span| SpanInfo {
            start: span.start + shift,
            end: span.end + shift,
            rule: span.rule.clone(),
            label: span.label.clone(),
        }));
    }
    spans
}

const ASSEMBLED_RAW_OUTPUT: &str = "*** *** *** *** custom~8f7622bb6003\n\
npi [NPI] npi 1234567890 dob <dob:dob> dob 02/29/2023\n\
Authorization: Bearer ***\nx-api-key: ***\nx-api-key: ***\n\
Authori\u{200b}zation: Bearer folded123456\n";

const ASSEMBLED_FOLDED_OUTPUT: &str = "*** *** *** *** custom~8f7622bb6003\n\
npi [NPI] npi 1234567890 dob <dob:dob> dob 02/29/2023\n\
Authorization: Bearer ***\nx-api-key: ***\nx-api-key: ***\n\
Authori\u{200b}zation: Bearer ***\n";

#[test]
fn assembled_hot_path_composition_matches_exact_outputs_and_bounded_allocations() {
    let redactor = assembled_hot_path_redactor(2);
    let unit = assembled_hot_path_unit();
    let unit_chars = unit.chars().count();

    // Every PII pass, the large custom charset, both validators, all three
    // replacement modes, both log builtins, the stage-1 trigger, and the
    // folded-only header meet in one composed redactor; pin the exact text,
    // spans, and counts before measuring any budget.
    let raw = redactor.scrub(unit).expect("the composed raw scrub runs");
    assert_eq!(raw.as_ref(), ASSEMBLED_RAW_OUTPUT);
    let raw_spans = redactor.find_spans(unit, true).expect("raw spans report");
    let unit_raw_spans = vec![
        span(0, 20, "pii_rule", "pii_rule"),
        span(21, 27, "pii_rule", "pii_rule"),
        span(28, 44, "pii_rule", "pii_rule"),
        span(45, 57, "pii_rule", "pii_rule"),
        span(58, 66, "custom", "custom_label"),
        span(67, 81, "npi", "npi"),
        span(97, 111, "dob", "dob"),
        span(149, 161, "auth", "auth"),
        span(173, 182, "apikey", "apikey"),
        span(183, 194, "seed", "seed"),
        span(183, 194, "apikey", "apikey"),
    ];
    assert_eq!(raw_spans, unit_raw_spans);
    let report = redactor.scrub_report(unit).expect("the report runs");
    assert_eq!(report.text, ASSEMBLED_RAW_OUTPUT);
    assert_eq!(report.spans, unit_raw_spans);
    assert_eq!(
        report.counts,
        vec![
            ("pii_rule".to_owned(), 4),
            ("custom".to_owned(), 1),
            ("npi".to_owned(), 1),
            ("dob".to_owned(), 1),
            ("auth".to_owned(), 1),
            ("apikey".to_owned(), 2),
            ("seed".to_owned(), 1),
        ]
    );

    // The folded lane adds the invisible-split Authorization header while the
    // multi-stage cascade still converges in two rounds.
    let folded = redactor
        .scrub_folded(unit, Mode::NfkcInvisible, false, None)
        .expect("the composed folded scrub runs");
    assert_eq!(folded.as_ref(), ASSEMBLED_FOLDED_OUTPUT);
    let folded_spans = redactor
        .find_spans_folded(unit, Mode::NfkcInvisible, false, None, true)
        .expect("folded spans report");
    let unit_folded_spans = vec![
        span(0, 20, "pii_rule", "pii_rule"),
        span(21, 27, "pii_rule", "pii_rule"),
        span(28, 44, "pii_rule", "pii_rule"),
        span(45, 57, "pii_rule", "pii_rule"),
        span(58, 66, "custom", "custom_label"),
        span(67, 81, "npi", "npi"),
        span(97, 111, "dob", "dob"),
        span(149, 161, "auth", "auth"),
        span(173, 182, "apikey", "apikey"),
        span(183, 194, "seed", "seed"),
        span(183, 194, "apikey", "apikey"),
        span(218, 230, "auth", "auth"),
    ];
    assert_eq!(folded_spans, unit_folded_spans);

    // Repeating the independent unit exercises every optimization together
    // at increasing scale: allocations stay bounded per input byte and grow
    // no faster than linearly, while every repeated offset tiles exactly.
    let sizes = [4usize, 16, 64];
    let mut raw_stats = Vec::with_capacity(sizes.len());
    let mut folded_stats = Vec::with_capacity(sizes.len());
    for &count in &sizes {
        let repeated = unit.repeat(count);
        let expected_raw = ASSEMBLED_RAW_OUTPUT.repeat(count);
        let expected_folded = ASSEMBLED_FOLDED_OUTPUT.repeat(count);
        let expected_raw_spans = tile_spans(&unit_raw_spans, count, unit_chars);
        let expected_folded_spans = tile_spans(&unit_folded_spans, count, unit_chars);

        let _ = measure_allocations(|| redactor.scrub(&repeated));
        let (out, stats) = measure_allocations(|| redactor.scrub(&repeated));
        assert_eq!(out.expect("scrub succeeds").as_ref(), expected_raw);
        assert_eq!(
            redactor.find_spans(&repeated, true).expect("raw spans"),
            expected_raw_spans,
            "raw spans mismatch at {count} units"
        );
        assert!(
            stats.calls <= 8 * count + 512,
            "raw scrub allocated {} calls at {count} units",
            stats.calls
        );
        assert!(
            stats.bytes <= 48 * repeated.len() + 64 * 1024,
            "raw scrub allocated {} bytes for {} input bytes at {count} units",
            stats.bytes,
            repeated.len()
        );
        raw_stats.push(stats);

        let _ = measure_allocations(|| {
            redactor.scrub_folded(&repeated, Mode::NfkcInvisible, false, None)
        });
        let (out, stats) = measure_allocations(|| {
            redactor.scrub_folded(&repeated, Mode::NfkcInvisible, false, None)
        });
        assert_eq!(
            out.expect("folded scrub succeeds").as_ref(),
            expected_folded
        );
        assert_eq!(
            redactor
                .find_spans_folded(&repeated, Mode::NfkcInvisible, false, None, true)
                .expect("folded spans"),
            expected_folded_spans,
            "folded spans mismatch at {count} units"
        );
        assert!(
            stats.calls <= 8 * count + 512,
            "folded scrub allocated {} calls at {count} units",
            stats.calls
        );
        assert!(
            stats.bytes <= 384 * repeated.len() + 64 * 1024,
            "folded scrub allocated {} bytes for {} input bytes at {count} units",
            stats.bytes,
            repeated.len()
        );
        folded_stats.push(stats);
    }
    for pair in raw_stats.windows(2) {
        let (previous, next) = (pair[0], pair[1]);
        assert!(
            next.calls <= previous.calls.saturating_mul(4).saturating_add(32),
            "raw scrub allocations grew faster than linearly: {raw_stats:?}"
        );
        assert!(
            next.bytes <= previous.bytes.saturating_mul(5).saturating_add(64 * 1024),
            "raw scrub bytes grew faster than linearly: {raw_stats:?}"
        );
    }
    for pair in folded_stats.windows(2) {
        let (previous, next) = (pair[0], pair[1]);
        assert!(
            next.calls <= previous.calls.saturating_mul(4).saturating_add(32),
            "folded scrub allocations grew faster than linearly: {folded_stats:?}"
        );
        assert!(
            next.bytes <= previous.bytes.saturating_mul(5).saturating_add(64 * 1024),
            "folded scrub bytes grew faster than linearly: {folded_stats:?}"
        );
    }
}
