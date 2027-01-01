use super::resolve::TEMPLATE_RENDERED_BYTES;
use super::segments::{DelimitedSlot, IndexBuf, NO_INDEX, run_end};
use super::state::ORDER_RADIX_PASSES;
use super::validators::{fill_suffix_verdicts, valid_ymd};
use super::*;
use crate::pii_impl::PiiRules;
use crate::secret_impl::SecretRules;

mod allowlists;
mod builtins;
mod kv;
mod literals;
mod overlap;
mod replacements;
mod url;

pub(super) fn rule(name: &str, kind: RuleSpecKind) -> RuleSpec {
    RuleSpec {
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
    }
}

pub(super) fn compile(specs: Vec<RuleSpec>) -> CompiledRedactor {
    CompiledRedactor::compile(specs, None, None).expect("specs compile")
}

pub(super) fn scrub(redactor: &CompiledRedactor, text: &str) -> String {
    redactor.scrub(text).expect("scan runs").into_owned()
}

#[test]
fn owner_claims_map_through_changed_and_empty_windows() {
    let growing = [WindowEdit {
        start: 2,
        end: 4,
        rep_len: 3,
    }];
    assert_eq!(
        map_claims_through_windows(&[(0, 1), (3, 5), (6, 7)], &growing),
        vec![(0, 1), (2, 6), (7, 8)]
    );
    let mut unsorted = vec![(3, 5), (0, 1), (6, 7), (3, 4)];
    normalize_owner_claims_in_place(&mut unsorted);
    assert_eq!(unsorted, vec![(0, 1), (3, 5), (6, 7)]);

    let empty = [WindowEdit {
        start: 2,
        end: 4,
        rep_len: 0,
    }];
    assert_eq!(
        map_claims_through_windows(&[(3, 4), (5, 6)], &empty),
        vec![(3, 4)]
    );

    let multiple = [
        WindowEdit {
            start: 2,
            end: 4,
            rep_len: 3,
        },
        WindowEdit {
            start: 6,
            end: 8,
            rep_len: 0,
        },
    ];
    assert_eq!(
        map_claims_through_windows(&[(1, 9)], &multiple),
        vec![(1, 8)]
    );
}

pub(super) fn prefix(name: &str, prefixes: &[&str], min_tail: usize) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Prefix {
            prefixes: prefixes.iter().map(|p| (*p).to_owned()).collect(),
            min_tail,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Token,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    )
}

pub(super) fn literal_segments(literals: &[&str]) -> RuleSpecKind {
    RuleSpecKind::Segment {
        segments: literals
            .iter()
            .map(|value| Seg::Literal {
                value: (*value).to_owned(),
                case_insensitive: false,
                capture: false,
            })
            .collect(),
        case_insensitive: false,
        left: Boundary::None,
        right: Boundary::None,
    }
}

pub(super) fn context(name: &str, phrases: &[&str], value: Vec<Seg>) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Context {
            phrases: phrases.iter().map(|p| (*p).to_owned()).collect(),
            value_segments: value,
            sep_chars: " \t:#-.".to_owned(),
            max_sep_bytes: 8,
            case_insensitive: true,
            left: Boundary::Word,
            right: Boundary::Word,
            target: RedactTarget::Value,
        },
    )
}

pub(super) fn run(charset: Charset, min: usize, max: Option<usize>) -> Seg {
    Seg::Run {
        charset,
        min,
        max,
        maximal: true,
        capture: false,
    }
}

fn custom(chars: &str) -> Charset {
    Charset::from_chars(chars).expect("ascii charset")
}

fn kv_rule(name: &str, keys: &[&str]) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Kv {
            keys: keys.iter().map(|k| (*k).to_owned()).collect(),
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: vec![Anchor::Query, Anchor::Conninfo],
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    )
}

pub(super) fn literals(name: &str, literals: &[&str]) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Literals {
            literals: literals
                .iter()
                .map(|literal| (*literal).to_owned())
                .collect(),
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    )
}

pub(super) fn builtin_rule(name: &str, spec: &str) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse(spec).expect("a known builtin spec"),
        },
    )
}

pub(super) fn url_rule(name: &str, schemes: &[&str], allow_hosts: &[&str]) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Url {
            schemes: schemes.iter().map(|scheme| (*scheme).to_owned()).collect(),
            allow_hosts: allow_hosts.iter().map(|host| (*host).to_owned()).collect(),
        },
    )
}

fn luhn_kv_card(quote_modes: Vec<QuoteMode>, allow_prefixes: Vec<String>) -> RuleSpec {
    let mut card = rule(
        "card",
        RuleSpecKind::Kv {
            keys: vec!["password".to_owned()],
            key_match: KeyMatch::Substring,
            separators: "._-".to_owned(),
            anchors: Vec::new(),
            allow_spaces: false,
            quote_modes,
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    card.validator = Some(Validator::Luhn);
    card.allow_prefixes = allow_prefixes;
    card
}

/// A `kv` rule over the credential names these tests write, with any
/// quote mode reachable from any position.
fn quoted_kv(quote_modes: Vec<QuoteMode>) -> RuleSpec {
    rule(
        "secret",
        RuleSpecKind::Kv {
            keys: ["password", "pwd", "token", "loc"]
                .iter()
                .map(|key| (*key).to_owned())
                .collect(),
            key_match: KeyMatch::Substring,
            separators: "._-".to_owned(),
            anchors: Vec::new(),
            allow_spaces: true,
            quote_modes,
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    )
}

/// A `context` rule for `phrase<sep><value>` with the value segments
/// supplied, left and right boundaries open and the value target selected.
pub(super) fn context_value(name: &str, phrase: &str, sep: &str, value: Vec<Seg>) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Context {
            phrases: vec![phrase.to_owned()],
            value_segments: value,
            sep_chars: sep.to_owned(),
            max_sep_bytes: sep.len(),
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
            target: RedactTarget::Value,
        },
    )
}

// --- identity, reports, caps -------------------------------------------

#[test]
fn scrub_is_the_identity_object_when_nothing_fires() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "nothing sensitive here";
    let out = redactor.scrub(text).expect("runs");
    assert!(matches!(out, Cow::Borrowed(_)));
    assert_eq!(out, text);
}

#[test]
fn contains_stops_at_the_first_firing_rule() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    assert!(redactor.contains("sk-abc12345").expect("no input cap"));
    assert!(!redactor.contains("nothing here").expect("no input cap"));
}

#[test]
fn find_spans_reports_codepoint_bounds_and_both_resolution_modes() {
    let redactor = compile(vec![
        rule("outer", literal_segments(&["abcdefghij"])),
        rule("inner", literal_segments(&["fghijklmno"])),
    ]);
    let resolved = redactor.find_spans("abcdefghijklmno", true).expect("runs");
    assert_eq!(resolved.len(), 1);
    assert_eq!((resolved[0].start, resolved[0].end), (0, 15));
    let raw = redactor.find_spans("abcdefghijklmno", false).expect("runs");
    assert_eq!(raw.len(), 2);
    // Codepoints, not bytes: "é" is one codepoint and two bytes.
    let accented = compile(vec![rule("acute", literal_segments(&["é"]))]);
    let spans = accented.find_spans("é!", true).expect("runs");
    assert_eq!((spans[0].start, spans[0].end), (0, 1));
}

// --- matched labels ----------------------------------------------------

fn labelled(name: &str, label: &str, literals: &[&str]) -> RuleSpec {
    let mut spec = rule(name, literal_segments(literals));
    spec.label = Some(label.to_owned());
    spec
}

/// The sorted, deduplicated label set `find_spans(text, false)` implies:
/// the oracle `matched_labels` is defined against.
fn unresolved_span_labels(redactor: &CompiledRedactor, text: &str) -> Vec<String> {
    let mut labels: Vec<String> = redactor
        .find_spans(text, false)
        .expect("runs")
        .into_iter()
        .map(|span| span.label)
        .collect();
    labels.sort_unstable();
    labels.dedup();
    labels
}

#[test]
fn matched_labels_reports_each_firing_label_sorted_and_deduplicated() {
    // Two rules share one label: the classification names that kind once,
    // whichever of them fires.
    let redactor = compile(vec![
        labelled("z_last", "credential", &["ZED"]),
        labelled("a_first", "credential", &["ALPHA"]),
        labelled("pii", "identifier", &["4111"]),
        labelled("never", "absent", &["never-present"]),
    ]);
    assert_eq!(
        redactor.matched_labels("ALPHA 4111 ZED").expect("runs"),
        vec!["credential", "identifier"]
    );
    assert_eq!(
        redactor.matched_labels("ZED only").expect("runs"),
        vec!["credential"]
    );
    assert!(
        redactor
            .matched_labels("nothing here")
            .expect("runs")
            .is_empty()
    );
}

#[test]
fn matched_labels_defaults_to_the_rule_name_where_report_counts_keep_it() {
    let redactor = compile(vec![
        rule("sk", literal_segments(&["sk-"])),
        labelled("api_key", "credential", &["apikey-"]),
    ]);
    let text = "sk-1 and apikey-2";
    assert_eq!(
        redactor.matched_labels(text).expect("runs"),
        vec!["credential", "sk"]
    );
    // `counts` is keyed on the rule NAME: a label is the classification.
    assert_eq!(
        redactor.scrub_report(text).expect("runs").counts,
        vec![("sk".to_owned(), 1), ("api_key".to_owned(), 1)]
    );
}

#[test]
fn matched_labels_agrees_with_contains_and_the_unresolved_span_labels() {
    // All seven rule kinds plus a namespace preset, so the invariant is
    // stated over every rule shape the engine has.
    let mut preset = rule(
        "preset",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("secret:default").expect("a preset"),
        },
    );
    preset.label = Some("credentials".to_owned());
    let mut exact = kv_rule("kv", &["password"]);
    exact.label = Some("credentials".to_owned());
    let redactor = compile(vec![
        prefix("prefix", &["sk-"], 4),
        exact,
        preset,
        rule("segment", literal_segments(&["/etc/passwd"])),
        context(
            "context",
            &["dob"],
            vec![run(custom("0123456789/"), 10, Some(10))],
        ),
        literals("literals", &["alpha-secret"]),
        url_rule("url", &["https"], &[]),
    ]);
    let samples = [
        ("", Vec::new()),
        ("nothing sensitive at all", Vec::new()),
        ("sk-abc12345", vec!["prefix"]),
        ("password=hunter2", vec!["credentials"]),
        ("token AKIAABCDEFGHIJKLMNOP", vec!["credentials"]),
        ("see /etc/passwd", vec!["segment"]),
        ("dob 02/29/2024", vec!["context"]),
        ("alpha-secret", vec!["literals"]),
        ("https://example.com", vec!["url"]),
        (
            "sk-abc12345 password=hunter2 /etc/passwd alpha-secret",
            vec!["credentials", "literals", "prefix", "segment"],
        ),
    ];
    for (text, expected) in samples {
        let labels = redactor.matched_labels(text).expect("runs");
        assert_eq!(labels, expected, "{text:?}");
        assert_eq!(
            labels.is_empty(),
            !redactor.contains(text).expect("runs"),
            "{text:?}: matched_labels and contains disagree"
        );
        assert_eq!(labels, unresolved_span_labels(&redactor, text), "{text:?}");
    }
}

#[test]
fn matched_labels_reports_a_rule_the_resolved_report_hides() {
    // Resolved mode keeps one winner of an overlap; the classification is
    // the unresolved scan, so both rules that matched are named.
    let redactor = compile(vec![
        labelled("outer", "outer-kind", &["abcdefghij"]),
        labelled("inner", "inner-kind", &["fghijklmno"]),
    ]);
    let text = "abcdefghijklmno";
    assert_eq!(
        redactor.matched_labels(text).expect("runs"),
        vec!["inner-kind", "outer-kind"]
    );
    assert_eq!(
        redactor.find_spans(text, true).expect("runs").len(),
        1,
        "the resolved report keeps one span"
    );
}

#[test]
fn matched_labels_refuses_an_oversized_input_whatever_the_policy() {
    // Under the redact policy `contains` answers `true`; a classification
    // that never examined the text must not look clean, so it refuses.
    let redactor = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "[overflow]");
    assert!(redactor.contains("sk-abc12345").expect("policy answers"));
    let error = redactor
        .matched_labels("sk-abc12345")
        .expect_err("a classification refuses");
    assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
}

#[test]
fn matched_labels_never_consults_the_span_budget() {
    // Classification emits no span list, so `max_spans` cannot bound the
    // scan: a zero budget still classifies every firing rule.
    let redactor = CompiledRedactor::compile(
        vec![prefix("sk", &["sk-"], 4), prefix("pk", &["pk-"], 4)],
        None,
        Some(0),
    )
    .expect("compiles");
    let text = "sk-abc12345 and pk-def67890";
    assert!(
        redactor.scrub(text).is_err(),
        "the span budget still bounds a scrub"
    );
    assert_eq!(
        redactor.matched_labels(text).expect("runs"),
        vec!["pk", "sk"]
    );
}

#[test]
fn fire_order_runs_earlier_stages_first_for_out_of_stage_order_rules() {
    let mut late_first = labelled("late_a", "stage1", &["LATE-A"]);
    late_first.stage = 1;
    let mut late_second = labelled("late_b", "stage1_b", &["LATE-B"]);
    late_second.stage = 1;
    let mut early = labelled("early", "stage0", &["EARLY"]);
    early.stage = 0;

    let redactor = compile(vec![late_first, late_second, early]);
    assert_eq!(
        redactor.fire_order,
        vec![2, 0, 1],
        "fire_order places stage 0 before stage 1 while preserving declaration order within a stage"
    );

    assert!(redactor.contains("EARLY").expect("runs"));
    assert!(redactor.contains("LATE-A").expect("runs"));
    assert!(!redactor.contains("nothing").expect("runs"));
    assert_eq!(
        redactor
            .matched_labels("LATE-B EARLY LATE-A")
            .expect("runs"),
        vec!["stage0", "stage1", "stage1_b"]
    );
    assert_eq!(
        redactor
            .matched_labels_folded(
                "EA\u{200b}RLY LATE-A",
                fold_impl::Mode::AsciiPrintable,
                false,
                None,
            )
            .expect("runs"),
        vec!["stage0", "stage1"]
    );
}

#[test]
fn matched_labels_folded_classifies_both_lanes() {
    let redactor = compile(vec![
        prefix("cennan", &["w-"], 32),
        rule("token", literal_segments(&["raw-token"])),
    ]);
    let evasion = format!("w-\u{200b}{}", "a".repeat(32));
    let mode = fold_impl::Mode::AsciiPrintable;
    assert!(
        redactor.matched_labels(&evasion).expect("runs").is_empty(),
        "the raw bytes do not match the grammar"
    );
    assert_eq!(
        redactor
            .matched_labels_folded(&evasion, mode, false, None)
            .expect("runs"),
        vec!["cennan"]
    );
    let mixed = format!("raw-token {evasion}");
    assert_eq!(
        redactor
            .matched_labels_folded(&mixed, mode, false, None)
            .expect("runs"),
        vec!["cennan", "token"]
    );
    for text in [evasion.as_str(), mixed.as_str(), "nothing", ""] {
        let labels = redactor
            .matched_labels_folded(text, mode, false, None)
            .expect("runs");
        assert_eq!(
            labels.is_empty(),
            !redactor
                .contains_folded(text, mode, false, None)
                .expect("runs"),
            "{text:?}: matched_labels_folded and contains_folded disagree"
        );
        let mut expected: Vec<String> = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs")
            .into_iter()
            .map(|span| span.label)
            .collect();
        expected.sort_unstable();
        expected.dedup();
        assert_eq!(labels, expected, "{text:?}");
    }
}

#[test]
fn matched_labels_folded_projects_an_allowlist_onto_the_original() {
    // The allowlist reads the candidate mapped back to the original text,
    // so an exempt raw value stays exempt even where the fold hides the
    // lookalike: the offset request is what keeps the two lanes from
    // classifying the same text differently.
    let mut exempt = prefix("sk", &["sk-"], 4);
    exempt.allow_exact = vec!["sk-demo".to_owned()];
    let redactor = compile(vec![exempt]);
    let mode = fold_impl::Mode::AsciiPrintable;
    assert!(
        redactor
            .matched_labels_folded("sk-demo", mode, false, None)
            .expect("runs")
            .is_empty()
    );
    assert_eq!(
        redactor
            .matched_labels_folded("sk-\u{200b}demo", mode, false, None)
            .expect("runs"),
        vec!["sk"]
    );
}

#[test]
fn matched_labels_covers_the_full_rule_budget() {
    // 256 rules with 256 distinct labels is `MAX_RULES`: the last label id
    // is 255, the top bit of the 32-byte set, so this pins the bitset's
    // boundary and the `u8` id without a 257th rule to reach it.
    let specs: Vec<RuleSpec> = (0..MAX_RULES)
        .map(|index| {
            let mut spec = rule(
                &format!("r{index:03}"),
                literal_segments(&[&format!("secret{index:03}")]),
            );
            spec.label = Some(format!("kind{index:03}"));
            spec
        })
        .collect();
    let redactor = compile(specs);
    let text: Vec<String> = (0..MAX_RULES)
        .map(|index| format!("secret{index:03}"))
        .collect();
    let text = text.join(" ");
    let expected: Vec<String> = (0..MAX_RULES)
        .map(|index| format!("kind{index:03}"))
        .collect();
    assert_eq!(redactor.matched_labels(&text).expect("runs"), expected);
    assert_eq!(unresolved_span_labels(&redactor, &text), expected);
}

#[test]
fn matched_labels_folded_treats_a_masked_position_as_non_printable() {
    // The Python boundary neutralizes a lone surrogate to U+FFFD and marks
    // its character position. That scalar is printable, so only the mask
    // rejoins the literal it was splitting; without it the classification
    // would disagree with the fire predicate on the same argument.
    let redactor = compile(vec![literals("known", &["AKIAIOSFODNN7EXAMPLE"])]);
    let text = "AKIA\u{fffd}IOSFODNN7EXAMPLE";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
    assert!(
        redactor
            .matched_labels_folded(text, mode, false, None)
            .expect("runs")
            .is_empty(),
        "the neutralized scalar is printable, so the raw fold keeps it"
    );
    assert_eq!(
        redactor
            .matched_labels_folded_masked(text, mode, false, None, &[4])
            .expect("runs"),
        vec!["known"]
    );
    assert!(
        redactor
            .contains_folded_masked(text, mode, false, None, &[4])
            .expect("runs"),
        "the mask is what makes the classification agree with the fire predicate"
    );
}

#[test]
fn matched_labels_folded_enforces_the_fold_arguments() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    // A bad `fold_fullstop` is a refusal, never a limit overflow.
    let refused = redactor
        .matched_labels_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("an impossible fold_fullstop refuses");
    assert!(!refused.is_limit_exceeded());
    // `max_chars` is fail-closed whatever the policy.
    let policy = redacting(vec![prefix("sk", &["sk-"], 4)], 64, "[overflow]");
    let error = policy
        .matched_labels_folded(
            "sk-abc12345",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(4),
        )
        .expect_err("over the fold budget");
    assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
}

#[test]
fn scrub_report_spans_match_resolved_find_spans() {
    let mut stage0 = rule("stage0", literal_segments(&["BETA"]));
    stage0.stage = 0;
    stage0.replace = Some(Replace::Literal("<S0>".to_owned()));
    let mut stage1_early = rule("stage1_early", literal_segments(&["ALPHA"]));
    stage1_early.stage = 1;
    stage1_early.replace = Some(Replace::Literal("<S1>".to_owned()));
    let mut stage1_overlap = rule("stage1_overlap", literal_segments(&["<S0>!"]));
    stage1_overlap.stage = 1;
    stage1_overlap.replace = Some(Replace::Literal("<BOTH>".to_owned()));
    let redactor = compile(vec![stage0, stage1_early, stage1_overlap]);

    // Stage 1 matches before stage 0: collected out of start order while
    // counts keep pipeline first-fire order.
    let out_of_order = "ALPHA BETA";
    let report = redactor.scrub_report(out_of_order).expect("runs");
    assert_eq!(
        report.spans,
        redactor.find_spans(out_of_order, true).expect("runs")
    );
    assert_eq!(
        report.counts,
        vec![("stage0".to_owned(), 1), ("stage1_early".to_owned(), 1)]
    );
    assert_eq!(
        report
            .spans
            .iter()
            .map(|span| (span.start, span.end, span.rule.as_str()))
            .collect::<Vec<_>>(),
        vec![(0, 5, "stage1_early"), (6, 10, "stage0")]
    );

    // Equal-start cross-stage overlap and multibyte UTF-8 offsets.
    let cross_stage = "é 🔐 ALPHA BETA!";
    let report = redactor.scrub_report(cross_stage).expect("runs");
    assert_eq!(
        report.spans,
        redactor.find_spans(cross_stage, true).expect("runs")
    );
    assert_eq!(
        report
            .spans
            .iter()
            .map(|span| (span.start, span.end, span.rule.as_str()))
            .collect::<Vec<_>>(),
        vec![
            (4, 9, "stage1_early"),
            (10, 14, "stage0"),
            (10, 15, "stage1_overlap"),
        ]
    );

    // Empty and no-match inputs.
    for clean in ["", "plain é 🔐 text"] {
        let report = redactor.scrub_report(clean).expect("runs");
        assert!(report.counts.is_empty());
        assert!(report.spans.is_empty());
        assert_eq!(
            report.spans,
            redactor.find_spans(clean, true).expect("runs")
        );
    }
}

#[test]
fn scrub_report_counts_merge_same_name_rules_in_first_fire_order() {
    // Two rules share a name: their hits merge into one count entry, kept
    // at the position where that name first fired, and each rule resolves
    // its slot once rather than scanning the counts per span.
    let redactor = compile(vec![
        rule("shared", literal_segments(&["aa"])),
        rule("other", literal_segments(&["bb"])),
        rule("shared", literal_segments(&["cc"])),
    ]);
    let report = redactor.scrub_report("cc bb aa aa").expect("runs");
    assert_eq!(
        report.counts,
        vec![("shared".to_owned(), 3), ("other".to_owned(), 1)]
    );
    // The scrubbed text is the same pass as `scrub`, and no rule fires on
    // a text it cannot match.
    assert_eq!(report.text, "*** *** *** ***");
    assert!(
        redactor
            .scrub_report("nothing")
            .expect("runs")
            .counts
            .is_empty()
    );
}

#[test]
fn max_spans_refuses_instead_of_truncating() {
    let spec = prefix("sk", &["sk-"], 4);
    let redactor = CompiledRedactor::compile(vec![spec], None, Some(1)).expect("compiles");
    let two = "sk-abc12345 and sk-def67890";
    let err = redactor.scrub(two).expect_err("second span refused");
    assert!(err.message().contains("max_spans"), "{}", err.message());
    assert_eq!(scrub(&redactor, "sk-abc12345"), "***");
}

// --- bounded max_rounds ------------------------------------------------

/// A literal rule at `stage` that rewrites `from` to `to`.
pub(super) fn rewrite(name: &str, stage: u8, from: &str, to: &str) -> RuleSpec {
    let mut spec = literals(name, &[from]);
    spec.stage = stage;
    spec.replace = Some(Replace::Literal(to.to_owned()));
    spec
}

pub(super) fn round_options(max_rounds: usize) -> CompiledRedactorOptions {
    CompiledRedactorOptions {
        max_rounds,
        ..CompiledRedactorOptions::default()
    }
}

pub(super) fn with_rounds(specs: Vec<RuleSpec>, max_rounds: usize) -> CompiledRedactor {
    CompiledRedactor::compile_with_options(specs, round_options(max_rounds)).expect("specs compile")
}

/// Two links of a chain that needs a second round: stage 1 turns `G` into
/// `XY` and stage 0 expands `XY`, so no single pass can see both.
fn two_link_cascade() -> Vec<RuleSpec> {
    vec![
        rewrite("grow", 1, "G", "XY"),
        rewrite("expand", 0, "XY", "abcdefghijkl"),
    ]
}

/// Three links, one per round: stage 2 turns `ccc` into `bbb`, stage 1
/// `bbb` into `aaa`, and stage 0 `aaa` into the final redaction.
fn three_link_cascade() -> Vec<RuleSpec> {
    vec![
        rewrite("third", 2, "ccc", "bbb"),
        rewrite("second", 1, "bbb", "aaa"),
        rewrite("first", 0, "aaa", "***"),
    ]
}

#[test]
fn max_rounds_is_validated_at_compile_time() {
    assert_eq!(MAX_ROUNDS, 32, "the documented round cap");
    for max_rounds in [0, MAX_ROUNDS + 1] {
        let error = CompiledRedactor::compile_with_options(Vec::new(), round_options(max_rounds))
            .err()
            .expect("out of range");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
        assert!(
            error.message().contains("max_rounds"),
            "{}",
            error.message()
        );
    }
    for max_rounds in [1, MAX_ROUNDS] {
        with_rounds(Vec::new(), max_rounds);
    }
}

#[test]
fn the_default_option_set_is_one_round() {
    // A derived `Default` would zero the field and refuse every ordinary
    // scan, so the default is pinned both as a value and as behaviour.
    assert_eq!(CompiledRedactorOptions::default().max_rounds, 1);
    let redactor = CompiledRedactor::compile_with_options(
        vec![rewrite("double", 0, "a", "aa")],
        CompiledRedactorOptions::default(),
    )
    .expect("the default options compile");
    assert_eq!(scrub(&redactor, "a"), "aa");
}

#[test]
fn one_round_runs_the_single_pass_only() {
    let redactor = with_rounds(two_link_cascade(), 1);
    assert_eq!(scrub(&redactor, "G"), "XY", "stage 1's own output stands");
    // The single-pass replacement every earlier release shipped.
    let double = with_rounds(vec![rewrite("double", 0, "a", "aa")], 1);
    assert_eq!(scrub(&double, "a"), "aa");
}

#[test]
fn a_second_round_converges_a_two_link_cascade() {
    let redactor = with_rounds(two_link_cascade(), 2);
    let text = "G";
    assert_eq!(scrub(&redactor, text), "abcdefghijkl");
    // The report comes out of the same pass as the redaction.
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.text, scrub(&redactor, text));
    assert_eq!(
        report.spans,
        redactor.find_spans(text, true).expect("converged")
    );
    assert_eq!(
        report.counts,
        vec![("grow".to_owned(), 1), ("expand".to_owned(), 1)]
    );
    // One edit per round, so two spans are charged and the confirmation
    // pass behind the spent budget charges nothing.
    let two_spans = CompiledRedactor::compile_with_options(
        two_link_cascade(),
        CompiledRedactorOptions {
            max_spans: Some(2),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    assert_eq!(scrub(&two_spans, text), "abcdefghijkl");
    let one_span = CompiledRedactor::compile_with_options(
        two_link_cascade(),
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let error = one_span.scrub(text).expect_err("two edits, one span");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
    // The folded pipeline converges to the same text and span geometry.
    let folded = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("converged");
    assert_eq!(folded, "abcdefghijkl");
    let folded_spans = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("converged");
    assert_eq!(geometry(&folded_spans), geometry(&report.spans));
}

#[test]
fn every_multi_round_refold_enforces_max_chars() {
    let redactor = with_rounds(two_link_cascade(), 2);
    // The input and round 0's `XY` fit. Only the converged round's
    // twelve-scalar output crosses the fold's independent cap.
    let error = redactor
        .scrub_folded("G", fold_impl::Mode::AsciiPrintable, false, Some(11))
        .expect_err("the final refold crosses max_chars");
    assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
}

#[test]
fn a_third_link_refuses_at_two_rounds() {
    let two = with_rounds(three_link_cascade(), 2);
    let error = two.scrub("ccc").expect_err("still changing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert!(
        error.message().contains("max_rounds"),
        "{}",
        error.message()
    );
    assert!(error.is_limit_exceeded(), "the round cap is a limit");
    // The same chain converges once the budget covers all three links.
    let three = with_rounds(three_link_cascade(), 3);
    assert_eq!(scrub(&three, "ccc"), "***");
}

#[test]
fn folded_only_growth_can_refuse_while_the_raw_lane_is_converged() {
    let redactor = with_rounds(vec![rewrite("double", 0, "ab", "abab")], 2);
    let text = "a\u{200b}b";

    assert_eq!(scrub(&redactor, text), text);
    let error = redactor
        .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the fold reveals a rule that keeps growing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
}

#[test]
fn cancelling_stage_edits_do_not_prove_a_fixed_point() {
    let specs = || {
        vec![
            rewrite("forward", 0, "a", "b"),
            rewrite("back", 1, "b", "a"),
        ]
    };
    // The single pass retains its old net output, but every stage still
    // changes bytes on every repeated round. Equal round-boundary text is
    // therefore not the zero-edit fixed point the round contract requires.
    assert_eq!(scrub(&with_rounds(specs(), 1), "a"), "a");
    let redactor = with_rounds(specs(), 2);
    let error = redactor.scrub("a").expect_err("the stages keep editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    let error = redactor
        .scrub_folded("a", fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the folded stages keep editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
}

#[test]
fn cancelling_edits_within_one_stage_do_not_prove_a_fixed_point() {
    let specs = || {
        vec![
            rewrite("drop", 0, "a", ""),
            rewrite("restore", 0, "b", "ab"),
        ]
    };
    // The two disjoint edits cancel in the stage's final bytes, but the
    // stage still changes bytes on every pass and must not converge.
    assert_eq!(scrub(&with_rounds(specs(), 1), "ab"), "ab");
    let redactor = with_rounds(specs(), 2);
    let error = redactor.scrub("ab").expect_err("the stage keeps editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    let error = redactor
        .scrub_folded("ab", fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("the folded stage keeps editing");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
}

#[test]
fn a_multi_round_scan_does_not_bound_its_output_by_max_input_chars() {
    // `max_input_chars` admits input, never an intermediate or final
    // output: a 95-scalar input may converge to 106 scalars under a
    // 100-scalar cap.
    let text = format!("{}G{}", "a".repeat(50), "a".repeat(44));
    assert_eq!(text.chars().count(), 95);
    let specs = || {
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "abcdefghijkl"),
        ]
    };
    let capped = CompiledRedactor::compile_with_options(
        specs(),
        CompiledRedactorOptions {
            max_input_chars: Some(100),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let out = scrub(&capped, &text);
    assert_eq!(out.chars().count(), 106);
    let folded = capped
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("the folded output may outgrow the input cap");
    assert_eq!(folded.chars().count(), 106);
    // The cap still refuses an input past it.
    let over = "a".repeat(101);
    assert_eq!(
        capped.scrub(&over).expect_err("input past the cap").kind(),
        RedactorErrorKind::InputLimitExceeded
    );
    // And no cap at all is required for a multi-round scan.
    let uncapped = with_rounds(specs(), 2);
    assert_eq!(scrub(&uncapped, "G"), "abcdefghijkl");
}

#[test]
fn the_growth_ceiling_admits_the_bound_and_refuses_one_past_it() {
    // A 100-byte input with a 101-byte first round leaves `B` at its
    // 64 KiB floor, so each case differs only in the second round's
    // expansion.
    let text = format!("{}G{}", "a".repeat(50), "a".repeat(49));
    assert_eq!(text.len(), 100);
    let grow = |replacement: &str| {
        let specs = vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", replacement),
        ];
        CompiledRedactor::compile_with_options(specs, round_options(2)).expect("specs compile")
    };
    // Round 1 writes `L0 - 2 + K` bytes: 65535, 65536 (the ceiling), and
    // one past it.
    for (expansion, expected) in [(65_436usize, 65_535usize), (65_437, 65_536)] {
        let out = grow(&"z".repeat(expansion))
            .scrub(&text)
            .expect("inside the ceiling");
        assert_eq!(out.len(), expected);
    }
    let error = grow(&"z".repeat(65_438))
        .scrub(&text)
        .expect_err("one past the ceiling");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        error.message(),
        "max_rounds growth ceiling exceeded: 65536 bytes from a 100-byte input and a 101-byte first round (rule \"expand\" in stage 0)"
    );
}

pub(super) fn assert_template_growth_refusal_before_render(
    redactor: &CompiledRedactor,
    text: &str,
) {
    for folded in [false, true] {
        TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.set(0));
        let error = if folded {
            redactor
                .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect_err("the template crosses the growth ceiling")
        } else {
            redactor
                .scrub(text)
                .expect_err("the template crosses the growth ceiling")
        };
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert_eq!(
            TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.get()),
            0,
            "the growth check must run before allocating the expanded template (folded={folded})"
        );
    }
}

#[test]
fn later_round_growth_is_checked_before_template_expansion() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(600)));
    let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XY"), expand], 2);

    assert_template_growth_refusal_before_render(&redactor, "G");
}

#[test]
fn diverged_raw_shadow_checks_growth_before_template_expansion() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(600)));
    let redactor = with_rounds(
        vec![
            prefix("tok", &["tok-"], 3),
            rewrite("plant_grow", 1, "P", "XY"),
            expand,
        ],
        2,
    );

    assert_template_growth_refusal_before_render(&redactor, "tok-123\tP");
}

#[test]
fn diverged_raw_shadow_attributes_tail_growth_refusal_to_growing_rule() {
    let expand_name = format!("expand_{}", "x".repeat(121));
    let mut expand = rewrite(&expand_name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(511)));
    let redactor = with_rounds(
        vec![
            prefix("tok", &["tok-"], 3),
            expand,
            rewrite("shrink", 0, "SSSS", "x"),
            rewrite("plant_grow", 1, "P", "XY"),
            rewrite("plant_shrink", 1, "Q", "SSSS"),
        ],
        2,
    );
    let text = format!("tok-123\tP Q {}", "a".repeat(200));

    let raw_err = redactor
        .scrub(&text)
        .expect_err("raw pipeline crosses the growth ceiling on the trailing slice");
    let folded_err = redactor
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("diverged raw shadow crosses the growth ceiling on the trailing slice");

    assert_eq!(raw_err.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(folded_err.kind(), RedactorErrorKind::RoundLimitExceeded);
    let expected_rule = format!("(rule {expand_name:?} in stage 0)");
    assert!(
        raw_err.message().contains(&expected_rule),
        "unexpected raw error: {}",
        raw_err.message()
    );
    assert_eq!(
        folded_err.message(),
        raw_err.message(),
        "diverged raw shadow must attribute trailing-slice growth refusal to the growing rule, matching scrub()"
    );
}

#[test]
fn confirmation_growth_is_checked_before_template_expansion() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "TRIGGER", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(600)));
    let redactor = with_rounds(
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("reveal", 1, "XY", "TRIGGER"),
            expand,
        ],
        2,
    );

    assert_template_growth_refusal_before_render(&redactor, "G");
}

#[test]
fn template_expansion_admits_the_exact_growth_ceiling() {
    let name = "r".repeat(128);
    let mut expand = rewrite(&name, 0, "XY", "");
    expand.replace = Some(Replace::Template("{rule}".repeat(512)));
    let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XY"), expand], 2);

    TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.set(0));
    let out = redactor.scrub("G").expect("the exact ceiling fits");
    assert_eq!(out.len(), 65_536);
    assert_eq!(TEMPLATE_RENDERED_BYTES.with(|bytes| bytes.get()), 65_536);
}

#[test]
fn capture_and_token_growth_checks_match_rendered_lengths() {
    let cases = [
        (Replace::MaskCapture("m".repeat(15)), true),
        (Replace::MaskCapture("m".repeat(16)), false),
        (Replace::Token(Some("t".repeat(4))), true),
        (Replace::Token(Some("t".repeat(5))), false),
    ];
    // N = 10,000 bytes and L0 = 45,000 bytes, so B = 90,000.
    // Each exact replacement is 17 bytes plus the preserved separator.
    let text = "G ".repeat(5_000);
    for (replace, fits) in cases {
        let mut capture = prefix("capture", &["XY"], 6);
        capture.replace = Some(replace);
        let redactor = with_rounds(vec![rewrite("grow", 1, "G", "XYabcdef"), capture], 2);
        let result = redactor.scrub(&text);
        if fits {
            assert_eq!(
                result.expect("the exact ceiling fits").len(),
                90_000,
                "the rendered length and the precomputed length agree"
            );
        } else {
            assert_eq!(
                result.expect_err("one byte past the ceiling").kind(),
                RedactorErrorKind::RoundLimitExceeded
            );
        }
    }
}

#[test]
fn span_budget_refuses_before_a_growth_capped_later_round_splice() {
    let text = format!("{}G{}", "a".repeat(50), "a".repeat(49));
    let redactor = CompiledRedactor::compile_with_options(
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "z".repeat(65_438).as_str()),
        ],
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    // Round 0 spends the only span. The next changing edit must refuse
    // that budget before its splice attempts an expansion past the
    // ceiling, rather than rendering the whole stage before checking.
    let error = redactor
        .scrub(&text)
        .expect_err("the second span is refused");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
}

#[test]
fn the_growth_ceiling_refuses_a_bound_its_arithmetic_cannot_hold() {
    for (input_bytes, round0_bytes) in [(usize::MAX, 0), (1, usize::MAX / 2 + 1)] {
        let error = GrowthCeiling::new(input_bytes, round0_bytes)
            .err()
            .expect("a ceiling this arithmetic cannot represent");
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert!(
            error.message().contains("overflowed"),
            "{}",
            error.message()
        );
    }
    // The exact boundary the checks allow.
    assert!(GrowthCeiling::new(usize::MAX / 8, usize::MAX / 2).is_ok());
}

#[test]
fn a_self_idempotent_kv_rule_is_not_recharged_after_the_first_round() {
    // `password=<value>` renders `password=***`, so round 1 re-fires the
    // same rule on its own output and reproduces those bytes. That second
    // match must charge nothing: one span is the whole budget.
    let redactor = CompiledRedactor::compile_with_options(
        vec![kv_rule("kv", &["password"])],
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let text = "password=hunter2";
    assert_eq!(scrub(&redactor, text), "password=***");
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.text, "password=***");
    assert_eq!(report.counts, vec![("kv".to_owned(), 1)]);
    assert_eq!(geometry(&report.spans), vec![(0, 16)]);
    assert_eq!(
        report.spans,
        redactor.find_spans(text, true).expect("converged")
    );
    // A round 0 that changes no bytes keeps the borrow.
    assert!(matches!(
        redactor.scrub("password=***").expect("converged"),
        Cow::Borrowed(_)
    ));
}

#[test]
fn no_op_edits_preserve_origin_coordinates_for_later_changes() {
    // Round 1 resolves the self-idempotent KV match beside a real edit in
    // the same stage. Only the real edit may be recorded, and the map must
    // carry the no-op region without shifting either span back to the `G`.
    let redactor = CompiledRedactor::compile_with_options(
        vec![
            kv_rule("kv", &["password"]),
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "z"),
        ],
        CompiledRedactorOptions {
            max_spans: Some(3),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let text = "password=hunter2 G";
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.text, "password=*** z");
    assert_eq!(
        report.counts,
        vec![
            ("kv".to_owned(), 1),
            ("grow".to_owned(), 1),
            ("expand".to_owned(), 1),
        ]
    );
    assert_eq!(geometry(&report.spans), vec![(0, 16), (17, 18), (17, 18)]);
    assert_eq!(
        report.spans,
        redactor.find_spans(text, true).expect("converged")
    );
    assert_eq!(
        report.spans,
        redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("converged")
    );
}

#[test]
fn a_self_idempotent_userinfo_rule_is_not_recharged_after_the_first_round() {
    let redactor = CompiledRedactor::compile_with_options(
        vec![rule(
            "userinfo",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::Log(LogRule::UriUserinfo),
            },
        )],
        CompiledRedactorOptions {
            max_spans: Some(1),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let text = "https://u:hunter2@h";
    assert_eq!(scrub(&redactor, text), "https://u:***@h");
    let report = redactor.scrub_report(text).expect("converged");
    assert_eq!(report.counts, vec![("userinfo".to_owned(), 1)]);
    assert_eq!(geometry(&report.spans), vec![(10, 17)]);
}

#[test]
fn a_no_op_round_keeps_the_carried_printability_mask() {
    // Stage 1 removes the `ZZ` that blocks the card's digit run, and stage
    // 0 reveals the card behind a neutralized lone surrogate only once the
    // blocking bytes are gone. The mask therefore has to survive round 0's
    // splices, including the self-idempotent kv match the round repeats.
    let card = || {
        let mut spec = rule(
            "reveal",
            RuleSpecKind::Prefix {
                prefixes: vec!["ak-".to_owned()],
                min_tail: 16,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Digits,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        spec.replace = Some(Replace::Literal("[card]".to_owned()));
        spec
    };
    let specs = || {
        vec![
            kv_rule("kv", &["password"]),
            card(),
            rewrite("unblock", 1, "ZZ", ""),
        ]
    };
    let text = "password=hunter2 ak-ZZ\u{fffd}4111111111111111";
    let masked_position = text
        .chars()
        .position(|scalar| scalar == '\u{fffd}')
        .expect("the fixture carries the surrogate");
    let redactor = with_rounds(specs(), 2);
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position])
            .expect("converged"),
        "password=*** [card]"
    );
    // Without a carried mask the printable replacement scalar breaks the
    // digit run, so the extra round cannot reveal the card.
    assert_eq!(
        redactor
            .scrub_folded(text, RENDERLESS, false, None)
            .expect("converged"),
        "password=*** ak-\u{fffd}4111111111111111"
    );
    // One round cannot reach the card at all, mask or not.
    let single = with_rounds(specs(), 1);
    assert_eq!(
        single
            .scrub_folded_masked(text, RENDERLESS, false, None, &[masked_position])
            .expect("single pass"),
        "password=*** ak-4111111111111111"
    );
}

/// Both round refusals (a text still changing after `max_rounds`, and a
/// splice that would pass the growth ceiling) must reach every method the
/// same way: the two scrubs answer the policy, the reports always refuse.
fn assert_round_limit_routing(specs: impl Fn() -> Vec<RuleSpec>, text: &str) {
    let throwing = with_rounds(specs(), 2);
    let redacting = CompiledRedactor::compile_with_options(
        specs(),
        CompiledRedactorOptions {
            limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
            ..round_options(2)
        },
    )
    .expect("specs compile");
    let mode = fold_impl::Mode::AsciiPrintable;
    assert_eq!(
        throwing.scrub(text).expect_err("refuses").kind(),
        RedactorErrorKind::RoundLimitExceeded
    );
    assert_eq!(
        throwing
            .scrub_folded(text, mode, false, None)
            .expect_err("refuses")
            .kind(),
        RedactorErrorKind::RoundLimitExceeded
    );
    // The policy answers the two scrubs fail-closed.
    assert_eq!(redacting.scrub(text).expect("policy answers"), "[overflow]");
    assert_eq!(
        redacting
            .scrub_folded(text, mode, false, None)
            .expect("policy answers"),
        "[overflow]"
    );
    // A report or a resolved span list can never be answered fail-closed.
    for error in [
        throwing.scrub_report(text).expect_err("reports refuse"),
        throwing.find_spans(text, true).expect_err("spans refuse"),
        throwing
            .find_spans_folded(text, mode, false, None, true)
            .expect_err("spans refuse"),
        redacting.scrub_report(text).expect_err("reports refuse"),
        redacting.find_spans(text, true).expect_err("spans refuse"),
        redacting
            .find_spans_folded(text, mode, false, None, true)
            .expect_err("spans refuse"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    }
}

#[test]
fn round_limits_route_through_the_limit_policy() {
    // One refusal from the round budget, one from the growth ceiling.
    assert_round_limit_routing(|| vec![rewrite("double", 0, "a", "aa")], "a");
    let growth = format!("{}G{}", "a".repeat(50), "a".repeat(49));
    assert_round_limit_routing(
        || {
            vec![
                rewrite("grow", 1, "G", "XY"),
                rewrite("expand", 0, "XY", "z".repeat(65_438).as_str()),
            ]
        },
        &growth,
    );
}

#[test]
fn round_limit_message_names_rule_and_stage_without_leaking_input() {
    let secret = "sk-live-SUPERSECRET987654";
    // Equal-length ping-pong across stages 1 and 2: stage 1 fires first in
    // the confirmation pass and never echoes the matched secret bytes.
    let mut forward = rule(
        "token_forward",
        RuleSpecKind::Literals {
            literals: vec![secret.to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    forward.stage = 1;
    forward.replace = Some(Replace::Literal("sk-live-ALTSECRET00000000".to_owned()));
    let mut back = rule(
        "token_back",
        RuleSpecKind::Literals {
            literals: vec!["sk-live-ALTSECRET00000000".to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    back.stage = 2;
    back.replace = Some(Replace::Literal(secret.to_owned()));
    let raw_redactor = with_rounds(vec![forward, back], 2);

    let raw_error = raw_redactor.scrub(secret).expect_err("raw refuses");
    assert_eq!(raw_error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        raw_error.message(),
        "max_rounds exceeded: still changing after 2 rounds (rule \"token_forward\" in stage 1)"
    );
    assert!(
        !raw_error.message().contains("SUPERSECRET") && !raw_error.message().contains("ALTSECRET"),
        "round-limit message must never echo matched bytes: {}",
        raw_error.message()
    );

    // Non-ASCII folded ping-pong so `mutated_fold` is `Some` on every round
    // and on the confirmation pass: only the folded lane can match
    // `folded_secret`.
    let folded_secret = "sk-live-\u{200b}SUPERSECRET987654";
    let folded_alt = "sk-live-ALTSECRET00000000000";
    assert_eq!(folded_secret.len(), folded_alt.len());
    let mut folded_forward = rule(
        "token_forward",
        RuleSpecKind::Literals {
            literals: vec![secret.to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    folded_forward.stage = 1;
    folded_forward.replace = Some(Replace::Literal(folded_alt.to_owned()));
    let mut folded_back = rule(
        "token_back",
        RuleSpecKind::Literals {
            literals: vec![folded_alt.to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    folded_back.stage = 2;
    folded_back.replace = Some(Replace::Literal(folded_secret.to_owned()));
    let folded_redactor = with_rounds(vec![folded_forward, folded_back], 2);
    let folded_error = folded_redactor
        .scrub_folded(folded_secret, fold_impl::Mode::AsciiPrintable, false, None)
        .expect_err("folded refuses");
    assert_eq!(folded_error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        folded_error.message(),
        "max_rounds exceeded: still changing after 2 rounds (rule \"token_forward\" in stage 1)"
    );
    assert!(
        !folded_error.message().contains("SUPERSECRET")
            && !folded_error.message().contains("ALTSECRET"),
        "round-limit message must never echo matched bytes: {}",
        folded_error.message()
    );

    // Length-changing confirmation failure also names the offending rule
    // and stage without including matched input bytes.
    let grow = rewrite("grow_loop", 2, "SECRET", "SECRETSECRET");
    let growing = with_rounds(vec![grow], 2);
    let error = growing.scrub(secret).expect_err("length-changing refuses");
    assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
    assert_eq!(
        error.message(),
        "max_rounds exceeded: still changing after 2 rounds (rule \"grow_loop\" in stage 2)"
    );
    assert!(
        !error.message().contains("SECRET") && !error.message().contains("sk-live"),
        "round-limit message must never echo matched bytes: {}",
        error.message()
    );

    // Growth-ceiling refusals also name the offending rule and stage
    // without echoing matched secret bytes, on both raw and folded lanes.
    let growth_redactor = with_rounds(
        vec![
            rewrite("seed_stage", 2, secret, "TRIGGER"),
            rewrite("burst_expand", 1, "TRIGGER", &"Z".repeat(35_000)),
        ],
        2,
    );
    let growth_raw = format!("{secret} {secret}");
    let growth_folded = format!("{folded_secret} {folded_secret}");
    for growth_error in [
        growth_redactor
            .scrub(&growth_raw)
            .expect_err("raw growth refuses"),
        growth_redactor
            .scrub_folded(&growth_folded, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("folded growth refuses"),
    ] {
        assert_eq!(growth_error.kind(), RedactorErrorKind::RoundLimitExceeded);
        assert!(
            growth_error
                .message()
                .ends_with("(rule \"burst_expand\" in stage 1)"),
            "growth-ceiling message must name rule and stage: {}",
            growth_error.message()
        );
        assert!(
            !growth_error.message().contains("SUPERSECRET")
                && !growth_error.message().contains("TRIGGER")
                && !growth_error.message().contains("sk-live"),
            "growth-ceiling message must never echo matched bytes: {}",
            growth_error.message()
        );
    }
}

#[test]
fn single_input_methods_stay_on_original_coordinates_across_rounds() {
    let redactor = with_rounds(two_link_cascade(), 2);
    let mode = fold_impl::Mode::AsciiPrintable;
    // `expand` fires only on round 1's `XY`. None of these methods may
    // classify or report that later-round match on the original `G`.
    assert!(redactor.contains("G").expect("single input"));
    assert!(
        redactor
            .contains_folded("G", mode, false, None)
            .expect("single input")
    );
    assert_eq!(
        redactor.matched_labels("G").expect("single input"),
        vec!["grow"]
    );
    assert_eq!(
        redactor
            .matched_labels_folded("G", mode, false, None)
            .expect("single input"),
        vec!["grow"]
    );
    let unresolved = redactor.find_spans("G", false).expect("single input");
    assert_eq!(geometry(&unresolved), vec![(0, 1)]);
    assert_eq!(unresolved[0].rule, "grow");
    let folded = redactor
        .find_spans_folded("G", mode, false, None, false)
        .expect("single input");
    assert_eq!(geometry(&folded), vec![(0, 1)]);
    assert_eq!(folded[0].rule, "grow");
}

// --- input limits and overflow policy ----------------------------------

fn options(max_input_chars: Option<usize>, limit_policy: LimitPolicy) -> CompiledRedactorOptions {
    CompiledRedactorOptions {
        max_input_chars,
        limit_policy,
        ..CompiledRedactorOptions::default()
    }
}

fn capped(specs: Vec<RuleSpec>, max_input_chars: usize) -> CompiledRedactor {
    CompiledRedactor::compile_with_options(
        specs,
        options(Some(max_input_chars), LimitPolicy::Throw),
    )
    .expect("specs compile")
}

fn redacting(specs: Vec<RuleSpec>, max_input_chars: usize, replacement: &str) -> CompiledRedactor {
    CompiledRedactor::compile_with_options(
        specs,
        options(
            Some(max_input_chars),
            LimitPolicy::Redact(replacement.to_owned()),
        ),
    )
    .expect("specs compile")
}

#[test]
fn max_input_chars_counts_scalar_values_and_includes_the_exact_cap() {
    let redactor = capped(Vec::new(), 3);
    // Three scalars, whatever their UTF-8 widths.
    for text in ["", "abc", "ééé", "日本語", "a\u{1f600}b"] {
        assert_eq!(redactor.scrub(text).expect("within the cap"), text);
    }
    for text in [
        "abcd",
        "éééé",
        "日本語x",
        "a\u{1f600}bc",
        "\u{10000}\u{10000}\u{10000}\u{10000}",
    ] {
        let error = redactor.scrub(text).expect_err("over the cap");
        assert_eq!(
            error.kind(),
            RedactorErrorKind::InputLimitExceeded,
            "{text:?} is over a three-scalar cap"
        );
    }
    let zero = capped(Vec::new(), 0);
    assert_eq!(zero.scrub("").expect("empty fits"), "");
    assert_eq!(
        zero.scrub("a")
            .expect_err("one scalar over a zero cap")
            .kind(),
        RedactorErrorKind::InputLimitExceeded
    );
}

#[test]
fn every_scan_method_enforces_max_input_chars_even_on_a_rule_free_redactor() {
    let redactor = capped(Vec::new(), 3);
    let over = "abcd";
    let expect_limit = |error: RedactorError| {
        assert_eq!(
            error.kind(),
            RedactorErrorKind::InputLimitExceeded,
            "{}",
            error.message()
        );
    };
    expect_limit(redactor.scrub(over).expect_err("over the cap"));
    expect_limit(redactor.contains(over).expect_err("over the cap"));
    expect_limit(redactor.find_spans(over, true).expect_err("over the cap"));
    expect_limit(redactor.find_spans(over, false).expect_err("over the cap"));
    expect_limit(redactor.scrub_report(over).expect_err("over the cap"));
    expect_limit(
        redactor
            .scrub_folded(over, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .contains_folded(over, fold_impl::Mode::AsciiPrintable, false, None)
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .scrub_folded_masked(over, fold_impl::Mode::AsciiPrintable, false, None, &[])
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .contains_folded_masked(over, fold_impl::Mode::AsciiPrintable, false, None, &[])
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .find_spans_folded(over, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect_err("over the cap"),
    );
    expect_limit(
        redactor
            .find_spans_folded(over, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect_err("over the cap"),
    );
    // The cap is a bound, not a rewrite: the identity holds at the cap.
    assert_eq!(redactor.scrub("abc").expect("within the cap"), "abc");
    assert!(!redactor.contains("abc").expect("within the cap"));
}

#[test]
fn input_span_and_char_budgets_count_as_limit_overflows() {
    let input = capped(Vec::new(), 1).scrub("ab").expect_err("over the cap");
    let spans = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(0))
        .expect("compiles")
        .scrub("sk-abc12345")
        .expect_err("over the span budget");
    let chars = compile(vec![prefix("sk", &["sk-"], 4)])
        .scrub_folded(
            "sk-abc12345",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(1),
        )
        .expect_err("over the char budget");
    for error in [input, spans, chars] {
        assert!(error.is_limit_exceeded(), "{error} is a limit overflow");
    }
    // A refusal is a bad argument, not bounded work: the public scan path
    // still surfaces it and the policy does not treat it as a limit.
    let refused = compile(vec![prefix("sk", &["sk-"], 4)])
        .scrub_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("an impossible fold_fullstop refuses");
    assert!(!refused.is_limit_exceeded());
    assert_eq!(
        RedactorErrorKind::InputLimitExceeded.as_str(),
        "input_limit_exceeded"
    );
}

#[test]
fn limit_policy_redact_answers_scrub_and_contains_fail_closed() {
    let over = "sk-abc12345";
    // The input cap is 3 scalars, so every scan of `over` overflows.
    let redactor = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "[overflow]");
    assert_eq!(redactor.scrub(over).expect("policy answers"), "[overflow]");
    assert!(redactor.contains(over).expect("policy answers"));
    let mode = fold_impl::Mode::AsciiPrintable;
    assert_eq!(
        redactor
            .scrub_folded(over, mode, false, None)
            .expect("policy answers"),
        "[overflow]"
    );
    assert!(
        redactor
            .contains_folded(over, mode, false, None)
            .expect("policy answers")
    );
    // A replacement equal to the input keeps the borrow contract intact.
    let echo = redacting(Vec::new(), 1, over);
    assert!(matches!(
        echo.scrub(over).expect("policy answers"),
        Cow::Borrowed(_)
    ));
    assert!(matches!(
        echo.scrub_folded(over, mode, false, None)
            .expect("policy answers"),
        Cow::Borrowed(_)
    ));
    // Within the cap the policy is invisible and the rule still redacts.
    let within = redacting(vec![prefix("sk", &["sk-"], 4)], 32, "[overflow]");
    assert_eq!(within.scrub(over).expect("within the cap"), "***");
    assert!(within.contains(over).expect("within the cap"));
}

#[test]
fn limit_policy_redact_still_refuses_span_reports() {
    let over = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "***");
    let text = "sk-abc12345";
    for error in [
        over.find_spans(text, true).expect_err("spans refuse"),
        over.find_spans(text, false).expect_err("spans refuse"),
        over.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect_err("spans refuse"),
        over.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect_err("spans refuse"),
        over.scrub_report(text).expect_err("reports refuse"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
    }
    // The span budget is a limit overflow too: `scrub` answers, the two
    // span reports still refuse a report they cannot complete.
    let budget = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        CompiledRedactorOptions {
            max_spans: Some(1),
            limit_policy: LimitPolicy::Redact("***".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("compiles");
    let two = "sk-abc12345 and sk-def67890";
    assert_eq!(budget.scrub(two).expect("policy answers"), "***");
    for error in [
        budget.find_spans(two, true).expect_err("spans refuse"),
        budget.find_spans(two, false).expect_err("spans refuse"),
        budget
            .find_spans_folded(two, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect_err("spans refuse"),
        budget
            .find_spans_folded(two, fold_impl::Mode::AsciiPrintable, false, None, false)
            .expect_err("spans refuse"),
        budget.scrub_report(two).expect_err("reports refuse"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
    }
    // The fold budget is the third limit overflow a report must never
    // turn into a successful fallback, including on a rule-free redactor.
    let char_budget = CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact("***".to_owned())),
    )
    .expect("compiles");
    for resolve_overlaps in [true, false] {
        let error = char_budget
            .find_spans_folded(
                "abc",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(1),
                resolve_overlaps,
            )
            .expect_err("char limit refuses");
        assert_eq!(error.kind(), RedactorErrorKind::CharLimitExceeded);
    }
}

#[test]
fn limit_policy_redact_discards_partial_staged_output() {
    let mut first = prefix("first", &["aa-"], 4);
    first.replace = Some(Replace::Literal("<first>".to_owned()));
    let mut second = prefix("second", &["bb-"], 4);
    second.stage = 1;
    let redactor = CompiledRedactor::compile_with_options(
        vec![first, second],
        CompiledRedactorOptions {
            max_spans: Some(1),
            limit_policy: LimitPolicy::Redact("[overflow]".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("compiles");
    let text = "aa-aaaa bb-bbbb";
    // Stage 0 has already replaced its match when stage 1 overflows the
    // cumulative span budget. Neither public body may leak that partial
    // output instead of the configured fail-closed answer.
    assert_eq!(redactor.scrub(text).expect("policy answers"), "[overflow]");
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("policy answers"),
        "[overflow]"
    );
}

#[test]
fn limit_policy_redact_answers_the_folded_limits() {
    let redactor = CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact("***".to_owned())),
    )
    .expect("compiles");
    let mode = fold_impl::Mode::AsciiPrintable;
    // The fold's own `max_chars` refusal is a limit overflow: the policy
    // answers it instead of the partial buffer or an error.
    assert_eq!(
        redactor
            .scrub_folded("abc", mode, false, Some(1))
            .expect("policy answers"),
        "***"
    );
    assert!(
        redactor
            .contains_folded("abc", mode, false, Some(1))
            .expect("policy answers")
    );
    // ... and so is a folded stage that exceeds `max_spans`.
    let budget = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        CompiledRedactorOptions {
            max_spans: Some(1),
            limit_policy: LimitPolicy::Redact("***".to_owned()),
            ..CompiledRedactorOptions::default()
        },
    )
    .expect("compiles");
    assert_eq!(
        budget
            .scrub_folded("sk-abc12345 sk-\u{200b}def67890", mode, false, None)
            .expect("policy answers"),
        "***"
    );
}

#[test]
fn fold_argument_refusals_win_over_the_input_limit() {
    let over = "sk-abc12345";
    let redactor = capped(vec![prefix("sk", &["sk-"], 4)], 3);
    // An incoherent `fold_fullstop` is a bad argument, never a limit
    // overflow, so it answers `Refused` before the input cap is read.
    let error = redactor
        .scrub_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("an impossible fold_fullstop refuses");
    assert_eq!(error.kind(), RedactorErrorKind::Refused);
    // ... and the input cap outranks the fold's char cap.
    let error = redactor
        .scrub_folded(over, fold_impl::Mode::AsciiPrintable, false, Some(1))
        .expect_err("the input cap wins");
    assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
    // The fail-closed policy swallows limit overflows only, so the fold
    // argument refusal still reaches the caller.
    let redacting_over = redacting(vec![prefix("sk", &["sk-"], 4)], 3, "***");
    for error in [
        redacting_over
            .scrub_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("the refusal is not a limit overflow"),
        redacting_over
            .contains_folded(over, fold_impl::Mode::AsciiPrintable, true, None)
            .expect_err("the refusal is not a limit overflow"),
    ] {
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
    }
    for resolve_overlaps in [true, false] {
        let error = redacting_over
            .find_spans_folded(
                over,
                fold_impl::Mode::AsciiPrintable,
                true,
                None,
                resolve_overlaps,
            )
            .expect_err("fold arguments precede the input cap");
        assert_eq!(error.kind(), RedactorErrorKind::Refused);
    }
}

#[test]
fn compile_with_options_charges_the_overflow_replacement_against_the_spec_budget() {
    let oversized = "x".repeat(MAX_SPEC_BYTES + 1);
    let error = CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact(oversized)),
    )
    .err()
    .expect("the replacement is spec bytes");
    assert_eq!(error.kind(), RedactorErrorKind::Refused);
    assert!(error.message().contains("budget"), "{}", error.message());

    // The inclusive budget covers the replacement AND the rules, not
    // merely each in isolation.
    let at_budget = "x".repeat(MAX_SPEC_BYTES);
    CompiledRedactor::compile_with_options(
        Vec::new(),
        options(None, LimitPolicy::Redact(at_budget.clone())),
    )
    .expect("a replacement exactly at the budget compiles");
    let error = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        options(None, LimitPolicy::Redact(at_budget)),
    )
    .err()
    .expect("rule bytes share the replacement's budget");
    assert_eq!(error.kind(), RedactorErrorKind::Refused);

    let redactor = CompiledRedactor::compile_with_options(
        vec![prefix("sk", &["sk-"], 4)],
        options(Some(64), LimitPolicy::Redact("***".to_owned())),
    )
    .expect("compiles");
    assert_eq!(redactor.max_input_chars(), Some(64));
    assert_eq!(redactor.overflow_replacement(), Some("***"));

    let throwing = compile(vec![prefix("sk", &["sk-"], 4)]);
    assert_eq!(throwing.max_input_chars(), None);
    assert_eq!(throwing.overflow_replacement(), None);
}

// --- folded detection ---------------------------------------------------

#[test]
fn scrub_folded_detects_through_invisibles_and_splices_the_original() {
    // Cennan's two PAT skeleton shapes: `w-`/`wa-` + 32, and
    // `cn-` + 12 + `.` + 43.
    let mut short = prefix("cennan_pat", &["wa-", "w-"], 32);
    if let RuleSpecKind::Prefix { tail_charset, .. } = &mut short.kind {
        *tail_charset = Charset::TokenDot;
    }
    let mut minted = prefix("cennan_minted", &["cn-"], 56);
    if let RuleSpecKind::Prefix { tail_charset, .. } = &mut minted.kind {
        *tail_charset = Charset::TokenDot;
    }
    let redactor = compile(vec![short, minted]);
    let text = format!("w-\u{200b}{}", "a".repeat(32));
    let folded = redactor
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("runs");
    assert_eq!(folded, "***");
    let text = format!("cn-123456\u{2014}789012.{}", "b".repeat(43));
    let folded = redactor
        .scrub_folded(&text, fold_impl::Mode::AsciiPrintable, false, None)
        .expect("runs");
    assert_eq!(folded, "***");
}

#[test]
fn scrub_folded_preserves_trailing_text_when_later_stage_folds_as_identity() {
    // Stage 0 redacts the only non-ASCII/invisible scalar in the text into
    // pure ASCII, so stage 1's fold is an identity (`origins == None`).
    // Stage 1 matching that replacement must not swallow trailing text to EOF.
    let mut stage0 = prefix("stage0", &["sk-"], 4);
    stage0.replace = Some(Replace::Literal("<STAGE0>".to_owned()));
    let mut stage1 = rule("stage1", literal_segments(&["<STAGE0>"]));
    stage1.stage = 1;
    stage1.replace = Some(Replace::Literal("<STAGE1>".to_owned()));
    let redactor = compile(vec![stage0, stage1]);

    let text = "lead sk-ab\u{200b}c12345 trailing text";
    for mode in [
        fold_impl::Mode::AsciiPrintable,
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
    ] {
        let out = redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs");
        assert_eq!(out, "lead <STAGE1> trailing text", "{mode:?}");
    }
}

#[test]
#[cfg(feature = "fold")]
fn scrub_folded_unfolds_nfkc_candidates_onto_the_original() {
    // Fullwidth `ｓｋ－` is `sk-` only after NFKC; the ORIGINAL fullwidth
    // span is what gets redacted.
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "ｓｋ\u{ff0d}abc12345";
    let folded = redactor
        .scrub_folded(
            text,
            fold_impl::Mode::NfkcInvisible,
            true,
            Some(text.chars().count() * 18),
        )
        .expect("runs");
    assert_eq!(folded, "***");
    // An NFKC mapping that turns a non-secret into a secret still gets
    // the original span, and a plain function call is untouched.
    assert_eq!(
        redactor
            .scrub_folded("nothing here", fold_impl::Mode::NfkcInvisible, true, None)
            .expect("runs"),
        "nothing here"
    );
}

// --- folded fire predicate ----------------------------------------------

/// Did `scrub_folded` fire? Observable because the spec's replacement is
/// `Drop`: dropping a non-empty match always changes the text.
fn dropping(redactor: &CompiledRedactor, text: &str, mode: fold_impl::Mode) -> bool {
    redactor
        .scrub_folded(text, mode, false, None)
        .expect("runs")
        != text
}

/// Every fold mode this build accepts.
pub(super) fn fold_modes() -> Vec<fold_impl::Mode> {
    #[cfg(feature = "fold")]
    const NFKC: &[fold_impl::Mode] = &[
        fold_impl::Mode::NfkcInvisible,
        fold_impl::Mode::NfkcDefaultIgnorable,
        fold_impl::Mode::NfkcRenderless,
    ];
    #[cfg(not(feature = "fold"))]
    const NFKC: &[fold_impl::Mode] = &[];
    [
        &[
            fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
            fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
            fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
            fold_impl::Mode::AsciiPrintable,
        ][..],
        NFKC,
    ]
    .concat()
}

#[test]
fn contains_folded_matches_scrub_folded_across_modes_and_stages() {
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Drop);
    // Stage 0 never matches, so stage 1 must reach the SAME single fold.
    let mut later = prefix("later", &["ak-"], 4);
    later.stage = 1;
    later.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk, later]);

    let cases = [
        ("sk-abc12345", fold_impl::Mode::AsciiPrintable),
        ("sk-\u{200b}abc12345", fold_impl::Mode::AsciiPrintable),
        (
            "sk-\u{200b}abc12345",
            fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
        ),
        ("ak-\u{200b}abc12345", fold_impl::Mode::AsciiPrintable),
        (
            "ak-abc12345",
            fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        ),
        ("nothing \u{200b}here", fold_impl::Mode::AsciiPrintable),
        ("sk-ab", fold_impl::Mode::AsciiPrintable),
        ("", fold_impl::Mode::AsciiPrintable),
    ];
    for (text, mode) in cases {
        assert_eq!(
            redactor
                .contains_folded(text, mode, false, None)
                .expect("runs"),
            dropping(&redactor, text, mode),
            "contains_folded disagrees with scrub_folded on {text:?} in {mode:?}"
        );
    }
    // The identity-fold lane answers exactly `contains`.
    for text in ["sk-abc12345", "ak-abc12345", "nothing here", "sk-ab"] {
        assert_eq!(
            redactor
                .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
                .expect("runs"),
            redactor.contains(text).expect("no input cap"),
            "the identity fold did not delegate to contains for {text:?}"
        );
    }
}

#[test]
fn contains_folded_answers_the_fire_predicate_not_a_text_difference() {
    // The replacement reproduces the match, so `scrub_folded` returns the
    // input unchanged while the rule demonstrably fires.
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Literal("sk-abc12345".to_owned()));
    let redactor = compile(vec![sk]);
    let text = "sk-abc12345";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs"),
        text
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs")
    );
    assert!(redactor.contains(text).expect("no input cap"));
}

#[test]
#[cfg(feature = "fold")]
fn contains_folded_validates_the_folded_capture() {
    // Superscript digits fold to ASCII under NFKC. The validator reads
    // the folded capture, so the Luhn-valid run fires and the ORIGINAL
    // superscript span is what gets redacted.
    let mut card = rule(
        "card",
        RuleSpecKind::Segment {
            segments: vec![run(Charset::Digits, 16, Some(16))],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    card.validator = Some(Validator::Luhn);
    card.replace = Some(Replace::Drop);
    let redactor = compile(vec![card]);
    let superscript = format!("\u{2074}{}", "\u{b9}".repeat(15));
    assert_eq!(
        redactor
            .scrub_folded(&superscript, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        ""
    );
    assert!(
        redactor
            .contains_folded(&superscript, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );
    let spans = redactor
        .find_spans_folded(
            &superscript,
            fold_impl::Mode::NfkcInvisible,
            false,
            None,
            true,
        )
        .expect("runs");
    assert_eq!(geometry(&spans), vec![(0, superscript.chars().count())]);

    // The folded-invalid control: the same 16-digit shape with a wrong
    // check digit. The rule matches, the validator rejects the folded
    // bytes, so nothing fires.
    let invalid = format!("\u{2074}{}\u{b2}", "\u{b9}".repeat(14));
    assert_eq!(
        redactor
            .scrub_folded(&invalid, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        invalid
    );
    assert!(
        !redactor
            .contains_folded(&invalid, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );

    // Mode isolation: the table modes keep superscripts as non-ASCII
    // scalars, so the digit run never forms.
    for mode in [
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
        fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
    ] {
        assert!(
            !redactor
                .contains_folded(&superscript, mode, false, None)
                .expect("runs"),
            "{mode:?}"
        );
    }
}

/// The valid bytes with an invisible injected in the middle, so the raw
/// lane never matches and the folded lane does.
#[cfg(feature = "fold")]
fn split_by(value: &str, invisible: char) -> String {
    let mid = value.len() / 2;
    let mid = (0..=mid)
        .rev()
        .find(|index| value.is_char_boundary(*index))
        .expect("a char boundary");
    format!("{}{invisible}{}", &value[..mid], &value[mid..])
}

/// A Luhn card behind one prefix, capturing the tail.
#[cfg(feature = "fold")]
fn masked_card_prefix() -> RuleSpec {
    let mut card = rule(
        "card",
        RuleSpecKind::Prefix {
            prefixes: vec!["ACM-".to_owned()],
            min_tail: 16,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Digits,
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    card.validator = Some(Validator::Luhn);
    card.replace = Some(Replace::MaskCapture("***".to_owned()));
    card
}

#[cfg(feature = "fold")]
fn assert_folded_only_match(redactor: &CompiledRedactor, text: &str) {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    assert_eq!(scrub(redactor, text), text, "the raw lane must not match");
    assert!(
        dropping(redactor, text, mode),
        "the folded lane must fire on {text:?}"
    );
    assert!(
        redactor
            .contains_folded(text, mode, false, None)
            .expect("runs"),
        "contains_folded must fire on {text:?}"
    );
    let whole = (0, text.chars().count());
    let resolved = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("runs");
    assert_eq!(geometry(&resolved), vec![whole], "resolved report");
    let unresolved = redactor
        .find_spans_folded(text, mode, false, None, false)
        .expect("runs");
    assert_eq!(geometry(&unresolved), vec![whole], "unresolved report");
}

#[test]
#[cfg(feature = "fold")]
fn folded_lane_validators_match_a_card_split_by_invisibles() {
    let redactor = compile(vec![masked_card_prefix()]);
    // A card split by three internal zero-width spaces, one with an
    // adjacent deletion gap right after the prefix, and another split
    // in three places.
    for text in [
        "ACM-4012\u{200b}8888\u{200b}8888\u{200b}1881",
        "ACM-\u{200b}4012888888881881",
        "ACM-4111\u{200b}8888\u{200b}8888\u{200b}1881",
    ] {
        assert_folded_only_match(&redactor, text);
    }
    // `mask_capture` keeps the frame and masks the whole original tail,
    // including a deletion gap adjacent to the frame.
    for text in [
        "ACM-4012\u{200b}8888\u{200b}8888\u{200b}1881",
        "ACM-\u{200b}4012888888881881",
    ] {
        assert_eq!(
            redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("runs"),
            "ACM-***",
            "{text:?}"
        );
    }
}

/// One Luhn rule of each custom kind whose capture is `value`, paired
/// with the text that hides the first half from the raw lane.
#[cfg(feature = "fold")]
fn luhn_rule_for_kind(kind: &str, value: &str) -> (RuleSpec, String) {
    let split = split_by(value, '\u{200b}');
    match kind {
        "prefix" => {
            let mut rule = rule(
                "card",
                RuleSpecKind::Prefix {
                    prefixes: vec!["ACM-".to_owned()],
                    min_tail: 16,
                    max_tail: None,
                    maximal: true,
                    tail_charset: Charset::Digits,
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                    escape_carveouts: false,
                },
            );
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, format!("ACM-{split}"))
        }
        "segment" => {
            let mut rule = rule(
                "card",
                RuleSpecKind::Segment {
                    segments: vec![run(Charset::Digits, 16, Some(16))],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            );
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, split)
        }
        "context" => {
            let mut rule = context("card", &["card"], vec![run(Charset::Digits, 16, Some(16))]);
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, format!("card:{split}"))
        }
        "delimited" => {
            let mut rule = rule(
                "card",
                RuleSpecKind::Segment {
                    segments: vec![delimited(
                        b'-',
                        Charset::Digits,
                        4,
                        Some(4),
                        4,
                        Some(4),
                        false,
                    )],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            );
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            // Four hyphen-separated groups of four digits, with the
            // invisible inside the last group.
            let (head, tail) = value[12..].split_at(2);
            let invisible = '\u{200b}';
            (
                rule,
                format!(
                    "{}-{}-{}-{head}{invisible}{tail}",
                    &value[0..4],
                    &value[4..8],
                    &value[8..12]
                ),
            )
        }
        _ => {
            let mut rule = rule(
                "card",
                RuleSpecKind::Kv {
                    keys: vec!["password".to_owned()],
                    key_match: KeyMatch::Exact,
                    separators: "._-".to_owned(),
                    anchors: Vec::new(),
                    allow_spaces: false,
                    quote_modes: vec![QuoteMode::Unquoted],
                    case_insensitive: true,
                    split_camel_case: false,
                    separator_equivalence: false,
                    case_fold: KeyCaseFold::Ascii,
                    preserve_key: true,
                },
            );
            rule.validator = Some(Validator::Luhn);
            rule.replace = Some(Replace::Drop);
            (rule, format!("password={split}"))
        }
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_lane_validators_read_the_folded_capture_for_every_rule_kind() {
    for kind in ["prefix", "segment", "delimited", "context", "kv"] {
        let (rule, text) = luhn_rule_for_kind(kind, "4111888888881881");
        let redactor = compile(vec![rule]);
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        assert_eq!(scrub(&redactor, &text), text, "{kind}: the raw lane");
        assert!(dropping(&redactor, &text, mode), "{kind}: the folded lane");
        assert!(
            redactor
                .contains_folded(&text, mode, false, None)
                .expect("runs"),
            "{kind}: contains_folded"
        );
        let whole = (0, text.chars().count());
        let spans = redactor
            .find_spans_folded(&text, mode, false, None, true)
            .expect("runs");
        assert_eq!(geometry(&spans), vec![whole], "{kind}: resolved report");

        let (rejecting_rule, rejected_text) = luhn_rule_for_kind(kind, "4111888888881882");
        let rejected = compile(vec![rejecting_rule]);
        assert_eq!(
            rejected
                .scrub_folded(&rejected_text, mode, false, None)
                .expect("runs"),
            rejected_text,
            "{kind}: a folded-invalid capture must not fire"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_lane_validators_read_the_folded_capture_for_every_validator() {
    for (validator, valid, invalid) in [
        (Validator::Luhn, "4111888888881881", "4111888888881882"),
        (
            Validator::IbanMod97,
            "GB82WEST12345698765432",
            "GB82WEST12345698765433",
        ),
        (Validator::Ipv4, "192.168.0.1", "256.0.0.1"),
        (Validator::UsSsn, "123-45-6789", "666-45-6789"),
        (Validator::UsAbaRouting, "021000021", "021000022"),
        (Validator::UsNpiLuhn, "1234567893", "1234567890"),
        (Validator::HasDigit, "ab1d", "abxd"),
        (
            Validator::GeoCoordinates,
            "37.7749,-122.4194",
            "95.1234,10.1234",
        ),
        (Validator::CalendarDate, "02/29/2024", "02/29/2023"),
    ] {
        assert!(
            validator.validate(valid),
            "{validator:?} rejects its sample"
        );
        assert!(
            !validator.validate(invalid),
            "{validator:?} accepts its rejected sample"
        );

        let mut hull = rule("v", literal_segments(&[valid]));
        hull.validator = Some(validator);
        hull.replace = Some(Replace::Drop);
        let redactor = compile(vec![hull]);
        let text = split_by(valid, '\u{200b}');
        let mode = fold_impl::Mode::NfkcDefaultIgnorable;
        assert_eq!(scrub(&redactor, &text), text, "{validator:?}: raw lane");
        assert!(
            dropping(&redactor, &text, mode),
            "{validator:?}: folded lane"
        );
        assert!(
            redactor
                .contains_folded(&text, mode, false, None)
                .expect("runs"),
            "{validator:?}: contains_folded"
        );

        let mut rejected_hull = rule("v", literal_segments(&[invalid]));
        rejected_hull.validator = Some(validator);
        rejected_hull.replace = Some(Replace::Drop);
        let rejected = compile(vec![rejected_hull]);
        let text = split_by(invalid, '\u{200b}');
        assert_eq!(
            rejected
                .scrub_folded(&text, mode, false, None)
                .expect("runs"),
            text,
            "{validator:?}: a folded-invalid capture must not fire"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn a_folded_lane_validator_fires_exactly_when_the_mode_removes_the_split() {
    let valid = "4111888888881881";
    let mut hull = rule("v", literal_segments(&[valid]));
    hull.validator = Some(Validator::Luhn);
    hull.replace = Some(Replace::Drop);
    let redactor = compile(vec![hull]);
    // U+2063 is Default Ignorable but outside the minimal set, so the
    // seven modes disagree on whether the literal appears.
    let text = split_by(valid, '\u{2063}');
    for mode in fold_modes() {
        let folded = fold_impl::fold_with_offsets(&text, mode, false, None, false)
            .expect("folds")
            .text
            .into_owned();
        let fires = folded.contains(valid);
        assert_eq!(
            dropping(&redactor, &text, mode),
            fires,
            "{mode:?} must fire exactly when its fold removes U+2063"
        );
        assert_eq!(
            redactor
                .contains_folded(&text, mode, false, None)
                .expect("runs"),
            fires,
            "{mode:?} predicate"
        );
    }
    // The mode-isolation pin on the two ends of that split.
    assert!(!dropping(
        &redactor,
        &text,
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal)
    ));
    assert!(dropping(
        &redactor,
        &text,
        fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable)
    ));
}

#[test]
fn folded_lanes_do_not_share_validator_memoization() {
    // The raw and folded lanes hold different bytes at the same offsets.
    // One scan answering both would replay the folded verdict for the raw
    // capture and report a raw span that no rule validated.
    let mut sk = rule(
        "sk",
        RuleSpecKind::Prefix {
            prefixes: vec!["sk-".to_owned()],
            min_tail: 1,
            max_tail: Some(5),
            maximal: true,
            tail_charset: Charset::NonWsDelim,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    sk.validator = Some(Validator::HasDigit);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    // Raw tail bytes 3..8 are `a\u{200b}a` (no digit); the folded tail is
    // `aa111` (a digit). Only the folded survivor is reported.
    let text = "sk-a\u{200b}a111";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);
    let spans = redactor
        .find_spans_folded(text, mode, false, None, false)
        .expect("runs");
    assert_eq!(geometry(&spans), vec![(0, text.chars().count())]);
}

#[test]
#[cfg(feature = "fold")]
fn nfkc_folded_lanes_do_not_share_validator_memoization() {
    let mut sk = rule(
        "sk",
        RuleSpecKind::Prefix {
            prefixes: vec!["ACM-".to_owned()],
            min_tail: 1,
            max_tail: Some(16),
            maximal: true,
            tail_charset: Charset::NonWsDelim,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    sk.validator = Some(Validator::HasDigit);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    // The raw capture is four fullwidth digits and `abcd` (no ASCII
    // digit); the folded capture holds `1234`. Only the folded span is
    // reported, and it covers the whole original tail.
    let text = "ACM-\u{ff11}\u{ff12}\u{ff13}\u{ff14}abcdefghijkl";
    let spans = redactor
        .find_spans_folded(text, fold_impl::Mode::NfkcInvisible, false, None, false)
        .expect("runs");
    assert_eq!(geometry(&spans), vec![(0, text.chars().count())]);
}

#[test]
#[cfg(feature = "fold")]
fn an_allowlisted_region_outranks_a_nested_valid_card() {
    // The allowlist runs on the mapped original text and before the
    // validator, so an exempt outer value spends its region and the
    // valid card nested inside it is never reported.
    let mut card = luhn_kv_card(vec![QuoteMode::Unquoted], vec!["vault:".to_owned()]);
    card.replace = Some(Replace::MaskCapture("***".to_owned()));
    let exempt = compile(vec![card]);
    // A zero-width space hides the key from the raw lane and a fullwidth
    // `=` hides the nested pair from it too, so only the folded lane sees
    // either pair.
    let text = "pass\u{200b}word=vault:password\u{ff1d}378282246310005";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    assert!(!exempt.contains(text).expect("runs"));
    assert_eq!(
        exempt.scrub_folded(text, mode, false, None).expect("runs"),
        text
    );
    assert!(
        !exempt
            .contains_folded(text, mode, false, None)
            .expect("runs")
    );
    assert!(
        exempt
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs")
            .is_empty()
    );

    // Removing the allowlist reveals the nested card.
    let mut revealed = luhn_kv_card(vec![QuoteMode::Unquoted], Vec::new());
    revealed.replace = Some(Replace::MaskCapture("***".to_owned()));
    let revealed = compile(vec![revealed]);
    assert!(
        revealed
            .contains_folded(text, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        revealed
            .scrub_folded(text, mode, false, None)
            .expect("runs"),
        "pass\u{200b}word=vault:password\u{ff1d}***"
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_folded_allowlist_lookalike_is_not_exempted() {
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.allow_exact = vec!["sk-abc12345".to_owned()];
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    // The folded text spells the exempt value; the original span does not,
    // so the exemption must not apply (fail closed).
    let text = "ｓｋ－abc12345";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        ""
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );

    // An allowance for the actual original span still survives the fold.
    let mut exempt = prefix("sk", &["sk-"], 4);
    exempt.allow_exact = vec![text.to_owned()];
    exempt.replace = Some(Replace::Drop);
    let exempt = compile(vec![exempt]);
    assert_eq!(
        exempt
            .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        text
    );
    assert!(
        !exempt
            .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_builtin_folded_allowlist_judges_original_text_and_rejects_lookalikes() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let mut pii = rule(
        "pii",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("pii:default").expect("known preset"),
        },
    );
    pii.allow_exact = vec!["a@b.co".to_owned()];
    let redactor = compile(vec![pii]);

    // Folded lookalike spells the exempt ASCII email after dropping the
    // zero-width space, but the original span does not match the allowlist.
    let lookalike = "mail a\u{200b}@b.co";
    assert!(
        redactor
            .contains_folded(lookalike, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(lookalike, mode, false, None)
            .expect("runs"),
        "mail ***"
    );

    // Original-spelling exemption still holds under a mutated fold when an
    // earlier invisible shifts folded byte offsets.
    let shifted_exempt = "note\u{200b}: a@b.co";
    assert!(
        !redactor
            .contains_folded(shifted_exempt, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(shifted_exempt, mode, false, None)
            .expect("runs"),
        shifted_exempt
    );

    // Exempt original spelling stays intact while a folded lookalike in
    // the same mutated input is redacted.
    let mixed = "note\u{200b}: a@b.co and c\u{200b}@d.co";
    assert!(
        redactor
            .contains_folded(mixed, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(mixed, mode, false, None)
            .expect("runs"),
        "note\u{200b}: a@b.co and ***"
    );

    // Allowlisting the exact original lookalike spelling exempts it across
    // both contains_folded and scrub_folded.
    let mut exempt_lookalike = rule(
        "pii",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("pii:default").expect("known preset"),
        },
    );
    exempt_lookalike.allow_exact = vec!["a\u{200b}@b.co".to_owned()];
    let exempt_lookalike = compile(vec![exempt_lookalike]);
    assert!(
        !exempt_lookalike
            .contains_folded(lookalike, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        exempt_lookalike
            .scrub_folded(lookalike, mode, false, None)
            .expect("runs"),
        lookalike
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_folded_rejection_never_hides_a_raw_survivor() {
    // The raw lane accepts the 16 ASCII digits; the folded lane sees the
    // trailing fullwidth digit as a 17th digit, so Luhn rejects there.
    // The union must still redact the raw span.
    let redactor = compile(vec![masked_card_prefix()]);
    let text = "ACM-4111888888881881\u{ff11}";
    assert!(redactor.contains(text).expect("runs"));
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        "ACM-***\u{ff11}"
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs")
    );
}

#[test]
#[cfg(feature = "fold")]
fn a_stage_splice_is_refolded_for_a_later_validator() {
    // Stage 0 writes an invisible-split card; stage 1 refolds that output
    // and validates the rejoined capture. A cached or unrefolded scan
    // would leave the card in clear.
    let mut seed = rule("seed", literal_segments(&["key"]));
    seed.replace = Some(Replace::Literal("ACM-\u{200b}4111888888881881".to_owned()));
    let mut card = masked_card_prefix();
    card.stage = 1;
    let redactor = compile(vec![seed, card]);
    assert_eq!(
        redactor
            .scrub_folded("key", fold_impl::Mode::NfkcDefaultIgnorable, false, None)
            .expect("runs"),
        "ACM-***"
    );
}

#[test]
fn folded_lane_containment_uses_mapped_original_coordinates() {
    let modes: &[fold_impl::Mode] = &[
        fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
        #[cfg(feature = "fold")]
        fold_impl::Mode::NfkcDefaultIgnorable,
    ];

    let digit_x = rule(
        "digit_x",
        RuleSpecKind::Segment {
            segments: vec![
                run(Charset::Digits, 1, None),
                Seg::Literal {
                    value: "x".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
            ],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    let redactor = compile(vec![digit_x]);
    let text = "4111\u{200b}1111x";

    for &mode in modes {
        // The folded lane yields one outer span covering the whole input;
        // later starting offsets inside that folded match share the same
        // mapped end and must be suppressed instead of inflating into 9
        // spans. The raw lane independently matches the trailing ASCII run.
        let unresolved = redactor
            .find_spans_folded(text, mode, false, None, false)
            .expect("runs");
        assert_eq!(
            geometry(&unresolved),
            vec![(0, 10), (5, 10)],
            "unresolved geometry for {mode:?}"
        );
        assert_eq!(
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs"),
            "***",
            "scrub_folded union for {mode:?}"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn an_allowlist_free_mutated_fold_is_not_the_identity() {
    // No allowlist means the fire predicate folds without offsets. A
    // mutated fold still owns the second lane, and the validator reads
    // the folded capture.
    let redactor = compile(vec![masked_card_prefix()]);
    let text = "ACM-4111\u{200b}888888881881";
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
            .expect("runs"),
        "ACM-***"
    );
    assert!(
        redactor
            .contains_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
            .expect("runs")
    );
}

#[test]
fn contains_folded_enforces_the_fold_arguments() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let tight = redactor
        .contains_folded(
            "sk-abc12345",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(4),
        )
        .expect_err("max_chars refuses");
    assert!(tight.message().contains("max_chars"), "{}", tight.message());
    let fullstop = redactor
        .contains_folded("x", fold_impl::Mode::AsciiPrintable, true, None)
        .expect_err("fold_fullstop refuses");
    assert!(
        fullstop.message().contains("fold_fullstop"),
        "{}",
        fullstop.message()
    );
}

#[test]
#[cfg(feature = "fold")]
fn contains_folded_nfkc_renderless_reveals_renderless_and_turkish_evasions() {
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);
    for text in [
        "sk-\u{3164}abc12345",
        "sk-ab\u{130}cdef",
        "sk-ab\u{131}cdef",
    ] {
        for mode in [
            fold_impl::Mode::NfkcInvisible,
            fold_impl::Mode::NfkcRenderless,
        ] {
            assert_eq!(
                redactor
                    .contains_folded(text, mode, true, None)
                    .expect("runs"),
                dropping(&redactor, text, mode),
                "contains_folded disagrees with scrub_folded on {text:?} in {mode:?}"
            );
        }
        assert!(
            !redactor
                .contains_folded(text, fold_impl::Mode::NfkcInvisible, true, None)
                .expect("runs"),
            "nfkc_invisible must not see through {text:?}"
        );
        assert!(
            redactor
                .contains_folded(text, fold_impl::Mode::NfkcRenderless, true, None)
                .expect("runs"),
            "nfkc_renderless must see through {text:?}"
        );
    }
    // Fullwidth `ｓｋ－` is `sk-` only after NFKC.
    let fullwidth = "ｓｋ\u{ff0d}abc12345";
    assert!(
        redactor
            .contains_folded(fullwidth, fold_impl::Mode::NfkcInvisible, true, None)
            .expect("runs")
    );
}

#[test]
fn folded_scan_is_monotonic_over_raw_scan_across_boundary_dropping_modes() {
    let jwt_redactor = compile(vec![rule(
        "jwt_tokens",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Log(LogRule::JwtTokens),
        },
    )]);
    let aws_redactor = compile(vec![rule(
        "aws_access_key",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Secret(SecretRules::AWS_ACCESS_KEY),
        },
    )]);
    let gh_redactor = compile(vec![rule(
        "github_token",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Secret(SecretRules::GITHUB_TOKEN),
        },
    )]);
    let mut luhn_card = rule(
        "card",
        RuleSpecKind::Segment {
            segments: vec![run(Charset::Digits, 16, Some(16))],
            case_insensitive: false,
            left: Boundary::Word,
            right: Boundary::Word,
        },
    );
    luhn_card.validator = Some(Validator::Luhn);
    let luhn_redactor = compile(vec![luhn_card]);

    let jwt = format!("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.{}", "A".repeat(43));
    let gh = format!("ghp_{}", "a".repeat(36));

    let cases: Vec<(&CompiledRedactor, String, &str)> = vec![
        (&jwt_redactor, format!("x\t{jwt}"), "x\t***"),
        (
            &aws_redactor,
            "label\nAKIAIOSFODNN7EXAMPLE".to_owned(),
            "label\n***",
        ),
        (&gh_redactor, format!("foo\u{00a0}{gh}"), "foo\u{00a0}***"),
        (&jwt_redactor, format!("user\r\n{jwt}"), "user\r\n***"),
        (&jwt_redactor, format!("x\u{200b}{jwt}"), "x\u{200b}***"),
        (&jwt_redactor, format!("™{jwt}"), "™***"),
        (&luhn_redactor, "\t4111111111111111".to_owned(), "\t***"),
    ];

    for (redactor, text, expected_raw) in &cases {
        assert!(
            redactor.contains(text).expect("no input cap"),
            "raw contains failed on {text:?}"
        );
        assert_eq!(scrub(redactor, text), *expected_raw);
        for mode in fold_modes() {
            assert!(
                redactor
                    .contains_folded(text, mode, false, None)
                    .expect("runs"),
                "contains_folded missed raw match on {text:?} in {mode:?}"
            );
            let scrubbed = redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs");
            assert_ne!(
                scrubbed,
                text.as_str(),
                "scrub_folded left secret intact on {text:?} in {mode:?}"
            );
        }
    }
}

#[test]
fn a_fold_revealed_match_never_hides_a_raw_one() {
    // One string, two secrets from the same rule: the dropped tab starts
    // the first `sk-` run inside a longer token in the folded lane (so
    // that lane misses it), and the dropped zero-width space is what the
    // second one needs the fold for (so the raw lane misses that one).
    // Neither lane sees both, so stopping after the folded lane found
    // something would leak the first secret.
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "x\tsk-abc12345 sk-\u{200b}def67890";
    assert_eq!(scrub(&redactor, text), "x\t*** sk-\u{200b}def67890");
    for mode in fold_modes() {
        assert_eq!(
            redactor
                .scrub_folded(text, mode, false, None)
                .expect("runs"),
            "x\t*** ***",
            "a lane's own hit hid the other lane's match in {mode:?}"
        );
    }
    // Each lane also needs its own containment cursor in the unresolved
    // report: the folded lane's later hit must not contain away the raw
    // lane's earlier one.
    let spans = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
        .expect("folded scan runs");
    assert_eq!(geometry(&spans), vec![(2, 13), (14, 26)]);
    // The same union where the fold is what reveals the second secret: the
    // renderless mode drops the tab that split it, and the raw lane keeps
    // the first secret that the same drop glued to `x`.
    assert_eq!(
        redactor
            .scrub_folded(
                "x\tsk-abc12345 sk-\tabc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                false,
                None
            )
            .expect("runs"),
        "x\t*** ***"
    );
}

#[test]
fn a_fold_dropped_separator_stays_inside_the_replaced_capture() {
    // Both lanes match the same frame, but the folded capture starts at
    // the dropped zero-width space and the raw capture after it. `beats`
    // breaks exact `(span, rule)` ties by capture length desc, so the
    // wider capture wins fail-closed instead of leaking `\u{200b}`.
    let tie = rule(
        "token_value",
        RuleSpecKind::Context {
            phrases: vec!["token".to_owned()],
            value_segments: vec![run(Charset::Token, 1, None)],
            sep_chars: " \u{200b}".to_owned(),
            max_sep_bytes: 4,
            case_insensitive: true,
            left: Boundary::Word,
            right: Boundary::Word,
            target: RedactTarget::Value,
        },
    );
    let redactor = compile(vec![tie]);
    let text = "token \u{200b}secret1234";
    assert_eq!(scrub(&redactor, text), "token \u{200b}***");
    assert_eq!(
        redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("runs"),
        "token ***"
    );
}

#[cfg(feature = "fold")]
#[test]
fn wider_raw_capture_wins_when_nfkc_folds_a_leading_value_scalar_into_a_separator() {
    // Under NFKC, a leading value character that folds into a separator
    // narrows the folded lane's capture while both lanes match the exact
    // same outer `(start, end, rule)`. `beats` picks the wider capture
    // fail-closed, so `scrub_folded` never leaks bytes that `scrub` hid.
    let context_rule = rule(
        "password_ctx",
        RuleSpecKind::Context {
            phrases: vec!["password".to_owned()],
            value_segments: vec![run(Charset::NonWsDelim, 1, None)],
            sep_chars: " :=".to_owned(),
            max_sep_bytes: 4,
            case_insensitive: true,
            left: Boundary::Word,
            right: Boundary::Word,
            target: RedactTarget::Value,
        },
    );
    let ctx_redactor = compile(vec![context_rule]);
    let fullwidth = "password: \u{ff1d}secret123";
    assert_eq!(scrub(&ctx_redactor, fullwidth), "password: ***");
    assert_eq!(
        ctx_redactor
            .scrub_folded(fullwidth, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        "password: ***"
    );

    let kv_rule = rule(
        "password_kv",
        RuleSpecKind::Kv {
            keys: vec!["password".to_owned()],
            key_match: KeyMatch::Exact,
            separators: "=".to_owned(),
            anchors: Vec::new(),
            allow_spaces: true,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    let kv_redactor = compile(vec![kv_rule]);
    let nbsp = "password=\u{00a0}secret123";
    assert_eq!(scrub(&kv_redactor, nbsp), "password=***");
    assert_eq!(
        kv_redactor
            .scrub_folded(nbsp, fold_impl::Mode::NfkcInvisible, false, None)
            .expect("runs"),
        "password=***"
    );
}

#[test]
fn one_span_is_charged_once_and_a_second_distinct_span_refuses() {
    // The trailing invisible scalar makes the fold non-identity; the raw
    // lane's and the folded lane's spans overlap into ONE resolved span
    // (the folded one grows over the dropped scalar), so `max_spans=1` fits.
    let redactor = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(1))
        .expect("specs compile");
    assert_eq!(
        redactor
            .scrub_folded(
                "sk-abc12345\u{200b}",
                fold_impl::Mode::AsciiPrintable,
                false,
                None
            )
            .expect("one span fits the budget"),
        "***"
    );
    // A raw-only secret and a fold-only one are two spans: the budget
    // refuses rather than silently dropping the one the union exposed.
    let error = redactor
        .scrub_folded(
            "sk-abc12345 sk-\u{200b}def67890",
            fold_impl::Mode::AsciiPrintable,
            false,
            None,
        )
        .expect_err("two spans exceed the budget");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
}

// --- neutralized lone surrogates (the FFI's printability mask) ----------

/// The table-only renderless mode: strictly UCD-printable, so a masked
/// lone surrogate drops while an unmasked literal `U+FFFD` stays a breaker.
const RENDERLESS: fold_impl::Mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);

#[test]
fn masked_fold_reveals_a_secret_split_by_a_neutralized_surrogate() {
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    // The surrogate sat at character 3; without its mask the printable
    // U+FFFD breaks the tail charset just as the surrogate itself would.
    let text = "sk-\u{fffd}abc12345";
    assert_eq!(
        redactor
            .scrub_folded(text, RENDERLESS, false, None)
            .expect("runs"),
        text
    );
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[3])
            .expect("runs"),
        "***"
    );
    assert!(
        redactor
            .contains_folded_masked(text, RENDERLESS, false, None, &[3])
            .expect("runs")
    );
    assert!(
        !redactor
            .contains_folded(text, RENDERLESS, false, None)
            .expect("runs")
    );
    // Under table-only `RENDERLESS`, a literal U+FFFD in the same position
    // is printable and stays a breaker: the mask, not the replacement
    // scalar, is the signal (`nfkc_renderless` drops literal U+FFFD too).
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &[])
            .expect("runs"),
        text
    );
}

#[test]
fn masked_fold_carries_the_mask_through_a_stage_splice() {
    // Stage 0 redacts the prefix, shifting the surviving surrogate into a
    // later stage's fold. The mask must follow it: a stage-1 freeze over
    // the spliced text that treated U+FFFD as printable would miss this.
    let mut first = prefix("zz", &["zz-"], 4);
    first.replace = Some(Replace::Drop);
    let mut second = prefix("ak", &["ak-"], 4);
    second.stage = 1;
    let redactor = compile(vec![first, second]);
    let text = "zz-0000 ak-\u{fffd}abc12345";
    let mask = [11];
    // Without the mask the stage-1 scan sees a printable U+FFFD and the
    // secret stays hidden; stage 0's Drop still applies.
    assert_eq!(
        redactor
            .scrub_folded(text, RENDERLESS, false, None)
            .expect("runs"),
        " ak-\u{fffd}abc12345"
    );
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("runs"),
        " ***"
    );
    assert!(
        redactor
            .contains_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("runs")
    );
}

#[test]
fn masked_fold_carries_the_mask_past_a_growing_replacement() {
    // The stage-0 replacement is a token, longer than the match it
    // replaced, so the carried index must track the output length rather
    // than the input's: the stage-1 rule behind it still sees the
    // surrogate as non-printable.
    let mut first = prefix("zz", &["zz-"], 4);
    first.replace = Some(Replace::Token(None));
    let mut second = prefix("ak", &["ak-"], 4);
    second.stage = 1;
    let redactor = compile(vec![first, second]);
    let text = "zz-0000 ak-\u{fffd}abc12345";
    let masked = redactor
        .scrub_folded_masked(text, RENDERLESS, false, None, &[11])
        .expect("runs");
    assert!(masked.ends_with(" ***"), "{masked:?}");
    assert!(!masked.contains('\u{fffd}'), "{masked:?}");
    // Without the mask the stage-1 rule cannot span the replacement.
    let unmasked = redactor
        .scrub_folded(text, RENDERLESS, false, None)
        .expect("runs");
    assert!(unmasked.ends_with(" ak-\u{fffd}abc12345"), "{unmasked:?}");
}

#[test]
fn masked_fold_leaves_the_ascii_printable_lane_unchanged() {
    // `ascii_printable` drops every non-ASCII scalar, so the surrogate's
    // replacement is gone before the mask could matter: both spellings
    // agree on the fold and the fire predicate.
    let redactor = compile(vec![prefix("sk", &["sk-"], 4)]);
    let text = "sk-\u{fffd}abc12345";
    let mode = fold_impl::Mode::AsciiPrintable;
    assert_eq!(
        redactor
            .scrub_folded_masked(text, mode, false, None, &[3])
            .expect("runs"),
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .contains_folded_masked(text, mode, false, None, &[3])
            .expect("runs"),
        redactor
            .contains_folded(text, mode, false, None)
            .expect("runs")
    );
}

#[cfg(feature = "fold")]
#[test]
fn nfkc_renderless_drops_literal_replacement_char_without_touching_unrelated_text() {
    let redactor = compile(vec![prefix("aws", &["AKIA"], 12)]);
    let split = "AKIA\u{fffd}IOSFODNN7EXAMPLE";
    assert!(
        redactor
            .contains_folded(split, fold_impl::Mode::NfkcRenderless, true, None)
            .expect("runs")
    );
    assert_eq!(
        redactor
            .scrub_folded(split, fold_impl::Mode::NfkcRenderless, true, None)
            .expect("runs"),
        "***"
    );
    let mixed = "caf\u{fffd} AKIA\u{fffd}IOSFODNN7EXAMPLE";
    assert_eq!(
        redactor
            .scrub_folded(mixed, fold_impl::Mode::NfkcRenderless, true, None)
            .expect("runs"),
        "caf\u{fffd} ***"
    );
    // Unrelated text containing U+FFFD is untouched (borrowed identity).
    let harmless = "caf\u{fffd}";
    let out = redactor
        .scrub_folded(harmless, fold_impl::Mode::NfkcRenderless, true, None)
        .expect("runs");
    assert_eq!(out, harmless);
    assert!(matches!(out, Cow::Borrowed(_)));
}

/// A report's codepoint geometry, as `(start, end)` pairs.
pub(super) fn geometry(spans: &[SpanInfo]) -> Vec<(usize, usize)> {
    spans.iter().map(|span| (span.start, span.end)).collect()
}

/// `text` with every reported codepoint range deleted.
fn delete_spans(text: &str, spans: &[SpanInfo]) -> String {
    text.chars()
        .enumerate()
        .filter(|(index, _)| {
            !spans
                .iter()
                .any(|span| span.start <= *index && *index < span.end)
        })
        .map(|(_, ch)| ch)
        .collect()
}

#[test]
fn folded_span_reports_map_back_to_the_input_geometry_in_every_mode() {
    // `Drop` so "the rule fired" and "the text changed" coincide.
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::Drop);
    let redactor = compile(vec![sk]);

    // Each mode with a scalar only it removes, so the fold is what
    // reveals the secret. The `ascii_printable` case keeps the tab in the
    // report because that lane still matches the raw text; every other
    // case exists only in the folded lane, mapped back over the scalar
    // the fold dropped. The NFKC rows add fullwidth `ｓｋ－abc12345`, which
    // is `sk-abc12345` only after NFKC, and whose three-byte scalars make
    // any byte-for-codepoint confusion visible.
    #[cfg(feature = "fold")]
    const NFKC: &[(&str, fold_impl::Mode, (usize, usize))] = &[
        (
            "ｓｋ\u{ff0d}abc12345",
            fold_impl::Mode::NfkcInvisible,
            (0, 11),
        ),
        (
            "ｓｋ\u{ff0d}abc12345",
            fold_impl::Mode::NfkcDefaultIgnorable,
            (0, 11),
        ),
        (
            "ｓｋ\u{ff0d}abc12345",
            fold_impl::Mode::NfkcRenderless,
            (0, 11),
        ),
    ];
    #[cfg(not(feature = "fold"))]
    const NFKC: &[(&str, fold_impl::Mode, (usize, usize))] = &[];
    let cases: Vec<(&str, fold_impl::Mode, (usize, usize))> = [
        &[
            ("x\tsk-abc12345", fold_impl::Mode::AsciiPrintable, (2, 13)),
            (
                "sk-\u{200b}abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Minimal),
                (0, 12),
            ),
            (
                "sk-\u{200b}abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::DefaultIgnorable),
                (0, 12),
            ),
            (
                "sk-\u{00ad}abc12345",
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                (0, 12),
            ),
        ][..],
        NFKC,
    ]
    .concat();

    for (text, mode, expected) in cases {
        for resolve_overlaps in [true, false] {
            let spans = redactor
                .find_spans_folded(text, mode, false, None, resolve_overlaps)
                .expect("scan runs");
            assert_eq!(
                geometry(&spans),
                vec![expected],
                "{text:?} in {mode:?} (resolve_overlaps={resolve_overlaps})"
            );
            assert_eq!(spans[0].rule, "sk");
            // The report IS the redaction: dropping the reported range
            // reproduces `scrub_folded` byte for byte.
            assert_eq!(
                delete_spans(text, &spans),
                redactor
                    .scrub_folded(text, mode, false, None)
                    .expect("scan runs")
            );
        }
        assert!(
            redactor
                .contains_folded(text, mode, false, None)
                .expect("scan runs"),
            "{text:?} in {mode:?} must fire"
        );
    }
}

#[test]
fn unresolved_folded_spans_keep_overlapping_candidates_and_drop_lane_ties() {
    // Two rules over the same 15-scalar run, plus a trailing dropped
    // scalar so both lanes scan. `outer` and `inner` overlap by five
    // scalars.
    let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
    outer.priority = 10;
    let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
    inner.priority = 0;
    let redactor = compile(vec![outer, inner]);
    let text = "abcdefghijklmno\u{200b}!";

    // Resolved: one fail-closed union, reported once.
    let resolved = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
        .expect("scan runs");
    assert_eq!(geometry(&resolved), vec![(0, 16)]);

    // Unresolved: every lane's surviving candidate, in input coordinates.
    // `(0, 10)` is reported ONCE even though both lanes project it, while
    // the two `inner` spellings both survive: the folded lane's end covers
    // the scalar its fold dropped (to the next kept scalar) and the raw
    // lane's stops at the match, so neither is a duplicate and neither
    // contains the other away.
    let unresolved = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
        .expect("scan runs");
    assert_eq!(geometry(&unresolved), vec![(0, 10), (5, 16), (5, 15)]);
    let rules: Vec<&str> = unresolved.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["outer", "inner", "inner"]);
}

#[test]
fn unresolved_folded_spans_deduplicate_exact_lane_ties() {
    // The dropped scalar sits after the match, so both lanes project the
    // same `(start, end, rule)`: the unresolved report must list the
    // redaction once, exactly as the resolved one does.
    // A budget of one also proves the tie is deduplicated BEFORE the
    // span is charged, rather than merely hidden from the final vector.
    let redactor = CompiledRedactor::compile(vec![prefix("sk", &["sk-"], 4)], None, Some(1))
        .expect("specs compile");
    let text = "sk-abc12345 \u{200b}";
    for resolve_overlaps in [true, false] {
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded(
                        text,
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                        resolve_overlaps
                    )
                    .expect("scan runs")
            ),
            vec![(0, 11)],
            "resolve_overlaps={resolve_overlaps}"
        );
    }
}

#[test]
fn folded_span_reports_delegate_to_the_raw_report_on_an_identity_fold() {
    // Printable ASCII folds to itself, so the folded report must agree
    // with the direct one instead of inventing a second lane.
    let redactor = compile(vec![
        prefix("sk", &["sk-"], 4),
        rule("inner", literal_segments(&["fghijklmno"])),
    ]);
    for text in ["x sk-abc12345", "abcdefghijklmno!", "nothing here", ""] {
        for resolve_overlaps in [true, false] {
            assert_eq!(
                redactor
                    .find_spans_folded(
                        text,
                        fold_impl::Mode::AsciiPrintable,
                        false,
                        None,
                        resolve_overlaps
                    )
                    .expect("scan runs"),
                redactor
                    .find_spans(text, resolve_overlaps)
                    .expect("scan runs"),
                "{text:?} (resolve_overlaps={resolve_overlaps})"
            );
        }
    }
}

#[test]
fn folded_spans_follow_a_frame_preserving_match_back_to_its_whole_span() {
    // `context` and `kv` replace only their capture, so the reported span
    // must still be the whole frame in INPUT coordinates: a map built from
    // the rendered capture would end the span inside the value (or, for a
    // longer replacement, past the input).
    let ctx = compile(vec![context(
        "pw",
        &["password"],
        vec![run(Charset::Token, 1, None)],
    )]);
    let text = "password \u{200b}secret1234!";
    for resolve_overlaps in [true, false] {
        assert_eq!(
            geometry(
                &ctx.find_spans_folded(
                    text,
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    None,
                    resolve_overlaps
                )
                .expect("scan runs")
            ),
            vec![(0, 20)],
            "resolve_overlaps={resolve_overlaps}"
        );
    }
    assert_eq!(
        ctx.scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("scan runs"),
        "password ***!"
    );

    let kv = compile(vec![quoted_kv(vec![QuoteMode::Single])]);
    let text = "password='sec\u{200b}ret'";
    assert_eq!(
        geometry(
            &kv.find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 18)]
    );
    assert_eq!(
        kv.scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("scan runs"),
        "password='***'"
    );

    // `mask_capture` replaces only its captured tail, so the report still
    // covers the `sk-` frame around the replaced window.
    let mut sk = prefix("sk", &["sk-"], 4);
    sk.replace = Some(Replace::MaskCapture("***".to_owned()));
    let masked = compile(vec![sk]);
    let text = "sk-\u{200b}abc12345";
    assert_eq!(
        geometry(
            &masked
                .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 12)]
    );
    assert_eq!(
        masked
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("scan runs"),
        "sk-***"
    );
}

#[test]
fn folded_spans_stay_exact_when_a_growing_frame_preserving_splice_precedes_a_masked_surrogate() {
    // Both bookkeeping walks run over the same input: the provenance map
    // tracks each stage splice in BYTES, and the carried mask tracks the
    // neutralized surrogate in SCALARS. The stage-0 replacement is longer
    // than the value it replaces, so the surrogate's index moves, and the
    // frame (`password=`) around the replaced window survives.
    let mut password = kv_rule("password", &["password"]);
    password.replace = Some(Replace::Literal("XXXXXXXXXXXXXXXX".to_owned()));
    let mut ak = prefix("ak", &["ak-"], 4);
    ak.stage = 1;
    let redactor = compile(vec![password, ak]);
    let text = "password=zzz ak-\u{fffd}abc12345";
    let mask = [16];

    for resolve_overlaps in [true, false] {
        assert_eq!(
            geometry(
                &redactor
                    .find_spans_folded_masked(
                        text,
                        RENDERLESS,
                        false,
                        None,
                        resolve_overlaps,
                        &mask
                    )
                    .expect("scan runs")
            ),
            vec![(0, 12), (13, 25)],
            "resolve_overlaps={resolve_overlaps}"
        );
    }
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("scan runs"),
        "password=XXXXXXXXXXXXXXXX ***"
    );
    // Without the mask the surrogate renders as a printable `U+FFFD`, so
    // the stage-1 rule cannot span it and only the pair is reported.
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(text, RENDERLESS, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 12)]
    );
}

#[test]
fn masked_fold_spans_follow_a_shrinking_stage_splice() {
    // The stage-0 `Drop` shrinks the text and shifts the surviving
    // surrogate, so both the stage-1 rule and its report depend on the
    // carried mask following the splice.
    let mut zz = prefix("zz", &["zz-"], 4);
    zz.replace = Some(Replace::Drop);
    let mut ak = prefix("ak", &["ak-"], 4);
    ak.stage = 1;
    let redactor = compile(vec![zz, ak]);
    let text = "zz-0000 ak-\u{fffd}abc12345";
    let mask = [11];

    let spans = redactor
        .find_spans_folded_masked(text, RENDERLESS, false, None, true, &mask)
        .expect("scan runs");
    assert_eq!(geometry(&spans), vec![(0, 7), (8, 20)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["zz", "ak"]);
    assert_eq!(
        redactor
            .scrub_folded_masked(text, RENDERLESS, false, None, &mask)
            .expect("scan runs"),
        " ***"
    );
    // The mask is what reveals the stage-1 match, so the unmasked report
    // stops at the pair the stage-0 rule redacted.
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(text, RENDERLESS, false, None, true)
                .expect("scan runs")
        ),
        vec![(0, 7)]
    );
}

#[test]
fn multi_stage_folded_reports_agree_with_the_fire_predicate() {
    // Stage 0's shorter replacement moves the stage-1 secret, so neither
    // the report nor the predicate can be answered from the input alone.
    let mut zz = prefix("zz", &["zz-"], 4);
    zz.replace = Some(Replace::Literal("<zz>".to_owned()));
    let mut ak = prefix("ak", &["ak-"], 4);
    ak.stage = 1;
    let redactor = compile(vec![zz, ak]);
    let mode = fold_impl::Mode::AsciiPrintable;

    let found = "zz-0000 ak-abc12345";
    let spans = redactor
        .find_spans_folded(found, mode, false, None, true)
        .expect("scan runs");
    assert_eq!(geometry(&spans), vec![(0, 7), (8, 19)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["zz", "ak"]);
    assert_eq!(
        redactor
            .scrub_folded(found, mode, false, None)
            .expect("scan runs"),
        "<zz> ***"
    );
    assert!(
        redactor
            .contains_folded(found, mode, false, None)
            .expect("scan runs")
    );

    // Text the stage-1 rule cannot reach answers an empty report and no
    // fire, so the agreement above is not vacuous.
    for quiet in ["ak-ab", "nothing here", ""] {
        assert!(
            redactor
                .find_spans_folded(quiet, mode, false, None, true)
                .expect("scan runs")
                .is_empty(),
            "{quiet:?}"
        );
        assert!(
            !redactor
                .contains_folded(quiet, mode, false, None)
                .expect("scan runs"),
            "{quiet:?}"
        );
    }
}

#[test]
fn folded_span_reports_survive_a_later_match_across_a_replacement_boundary() {
    // Stage 0 is visible only after dropping the zero-width scalar. Its
    // growing replacement is then part of a larger stage-1 match, so the
    // second report must compose the fold map with the splice map rather
    // than returning stage-text coordinates.
    let mut first = rule("first", literal_segments(&["secret"]));
    first.replace = Some(Replace::Literal("<redacted>".to_owned()));
    let mut second = rule("second", literal_segments(&["<redacted> after"]));
    second.stage = 1;
    second.replace = Some(Replace::Drop);
    let redactor = compile(vec![first, second]);
    let text = "before se\u{200b}cret after tail";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);

    assert!(
        redactor
            .find_spans(text, true)
            .expect("raw scan runs")
            .is_empty()
    );
    let spans = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("folded scan runs");
    assert_eq!(geometry(&spans), vec![(7, 14), (7, 20)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["first", "second"]);
    assert_eq!(
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scan runs"),
        "before  tail"
    );
}

#[test]
fn folded_span_reports_compose_a_later_fold_across_a_dropped_span() {
    // Stage 0 drops the middle of what stage 1 matches only after its own
    // zero-width scalar folds away. The later report must map through both
    // transformations and cover the source bytes that no longer occupy any
    // width in the stage-1 text.
    let mut first = rule("first", literal_segments(&["secret"]));
    first.replace = Some(Replace::Drop);
    let mut second = rule("second", literal_segments(&["before  after"]));
    second.stage = 1;
    second.replace = Some(Replace::Drop);
    let redactor = compile(vec![first, second]);
    let text = "before secret\u{200b} after";
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Minimal);

    let spans = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("folded scan runs");
    // The stage-0 folded candidate also owns the zero-width scalar at its
    // end boundary, so its source span ends at 14 rather than 13.
    assert_eq!(geometry(&spans), vec![(0, text.chars().count()), (7, 14)]);
    let rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    assert_eq!(rules, vec!["second", "first"]);
    assert_eq!(
        redactor
            .scrub_folded(text, mode, false, None)
            .expect("folded scan runs"),
        ""
    );
}

#[test]
fn folded_span_reports_enforce_the_fold_arguments_on_an_empty_redactor() {
    // A rule-free redactor is still a fold: `max_chars` and the
    // `fold_fullstop` argument must fire exactly as on a compiled one,
    // and the argument refusal wins over every limit.
    let empty = compile(Vec::new());
    for resolve_overlaps in [true, false] {
        let tight = empty
            .find_spans_folded(
                "abc",
                fold_impl::Mode::AsciiPrintable,
                false,
                Some(1),
                resolve_overlaps,
            )
            .expect_err("max_chars refuses");
        assert_eq!(tight.kind(), RedactorErrorKind::CharLimitExceeded);
        let fullstop = empty
            .find_spans_folded(
                "abc",
                fold_impl::Mode::AsciiPrintable,
                true,
                Some(1),
                resolve_overlaps,
            )
            .expect_err("fold_fullstop refuses");
        assert_eq!(fullstop.kind(), RedactorErrorKind::Refused);
    }
    // No limit at all, and no rule to fire: an empty report.
    assert!(
        empty
            .find_spans_folded("abc", fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("scan runs")
            .is_empty()
    );
}

#[test]
fn a_growing_stage_splice_past_max_chars_refuses_the_resolved_report() {
    // The stage-0 replacement is longer than the input, so the next
    // populated stage's fold runs past `max_chars`. The unresolved report
    // folds the input ONCE and replays no splice, so its budget still fits.
    let mut zz = prefix("zz", &["zz-"], 4);
    zz.replace = Some(Replace::Literal("XXXXXXXXXXXXXXXX".to_owned()));
    let mut later = prefix("yy", &["yy-"], 4);
    later.stage = 1;
    let redactor = compile(vec![zz, later]);
    let over = redactor
        .find_spans_folded(
            "zz-abcd",
            fold_impl::Mode::AsciiPrintable,
            false,
            Some(14),
            true,
        )
        .expect_err("the spliced buffer is past max_chars");
    assert_eq!(over.kind(), RedactorErrorKind::CharLimitExceeded);
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(
                    "zz-abcd",
                    fold_impl::Mode::AsciiPrintable,
                    false,
                    Some(14),
                    false
                )
                .expect("one fold fits")
        ),
        vec![(0, 7)]
    );
}

#[test]
fn the_span_budget_charges_resolved_unions_once_and_aborts_unresolved_floods() {
    let mut outer = rule("outer", literal_segments(&["abcdefghij"]));
    outer.priority = 10;
    let mut inner = rule("inner", literal_segments(&["fghijklmno"]));
    inner.priority = 0;
    let redactor =
        CompiledRedactor::compile(vec![outer, inner], None, Some(1)).expect("specs compile");
    let text = "abcdefghijklmno\u{200b}!";
    // One resolved union fits the budget of one.
    assert_eq!(
        geometry(
            &redactor
                .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
                .expect("one span fits")
        ),
        vec![(0, 16)]
    );
    // The unresolved flood is past it before the second rule is done.
    let over = redactor
        .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, false)
        .expect_err("three spans exceed the budget");
    assert_eq!(over.kind(), RedactorErrorKind::SpanLimitExceeded);
}

/// Naive unmemoized reference for `Seg::Delimited::match_end`, used to
/// prove the memoized chain caches agree at every position in both scan
/// directions and across every parameter combination.
#[expect(
    clippy::too_many_arguments,
    reason = "test oracle mirroring Seg::Delimited fields verbatim"
)]
fn reference_delimited_end(
    text: &str,
    pos: usize,
    delim: u8,
    charset: &CompiledCharset,
    min_parts: usize,
    max_parts: Option<usize>,
    min_part_len: usize,
    max_part_len: Option<usize>,
    trailing_delim: bool,
) -> Option<usize> {
    let bytes = text.as_bytes();
    let part_len = |at: usize| -> usize {
        let at = at.min(bytes.len());
        let available = run_end(text, bytes, at, charset) - at;
        let len = match max_part_len {
            Some(limit) => available.min(limit),
            None => available,
        };
        // A part never starts before the position it is measured from, even
        // where a non-ASCII delimiter byte landed off a char boundary.
        floor_char_boundary(text, at + len).max(at) - at
    };
    let mut at = pos;
    let mut parts = 0usize;
    loop {
        let len = part_len(at);
        if len < min_part_len {
            break;
        }
        parts += 1;
        at += len;
        if bytes.get(at) != Some(&delim) {
            break;
        }
        if max_parts.is_some_and(|limit| parts >= limit) {
            if trailing_delim && text.is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
        if part_len(at + 1) >= min_part_len {
            at += 1;
        } else {
            if trailing_delim && text.is_char_boundary(at + 1) {
                at += 1;
            }
            break;
        }
    }
    if parts < min_parts { None } else { Some(at) }
}

#[test]
fn delimited_memo_agrees_with_reference_across_configurations_and_directions() {
    let configs: Vec<(u8, Charset, Vec<&str>)> = vec![
        (
            b'/',
            Charset::PathSeg,
            vec![
                "/a/a/a/a/a",
                "a/bb/ccc/dddd/e/",
                "aa/bbb/cc//dd/",
                "///a/b//c///",
                "a/a/a/a/",
                "single",
            ],
        ),
        (
            b'-',
            Charset::Token,
            vec!["-------", "--a--b---c--", "a-bb-ccc-dddd-", "-a-b-c-d-e-"],
        ),
        (
            b'/',
            Charset::NonWsDelim,
            vec!["é/éé/ééé/é", "/é/a/éé/b/", "a/b/c d/e/f"],
        ),
        (
            b'-',
            Charset::NonWsDelim,
            vec!["é-éé-é-éé--é---", "aé--aé--aé--", "éa-é-éé-a-"],
        ),
    ];

    for (delim, charset, texts) in configs {
        let charset = compiled_charset(&charset);
        let charsets = [charset];
        for text in texts {
            let bytes = text.as_bytes();
            let positions: Vec<usize> = text.char_indices().map(|(i, _)| i).collect();
            for min_parts in [1, 2, 3] {
                for max_parts in [None, Some(1), Some(2), Some(3), Some(5)] {
                    if max_parts.is_some_and(|m| m < min_parts) {
                        continue;
                    }
                    for min_part_len in [1, 2, 3] {
                        for max_part_len in [None, Some(1), Some(2), Some(3)] {
                            if max_part_len.is_some_and(|m| m < min_part_len) {
                                continue;
                            }
                            for trailing_delim in [false, true] {
                                let seg = CompiledSeg::Delimited {
                                    delim,
                                    charset,
                                    min_parts,
                                    max_parts,
                                    min_part_len,
                                    max_part_len,
                                    trailing_delim,
                                    capture: false,
                                };
                                // Forward sweep (the order a Segment or
                                // Context rule scans in) and backward sweep
                                // (the non-monotonic order an overlapping
                                // Context value walks), each with the sparse
                                // memo and with a zero budget that forces the
                                // dense table on its first productive walk —
                                // so both shapes are held to the same oracle.
                                for force_dense in [false, true] {
                                    let mut fwd = if force_dense {
                                        RunMemo::with_budgets(&charsets, text, 0, 0)
                                    } else {
                                        RunMemo::new(&charsets, text)
                                    };
                                    for &pos in &positions {
                                        let actual = seg.match_end(bytes, pos, &mut fwd);
                                        let expected = reference_delimited_end(
                                            text,
                                            pos,
                                            delim,
                                            &charset,
                                            min_parts,
                                            max_parts,
                                            min_part_len,
                                            max_part_len,
                                            trailing_delim,
                                        );
                                        assert_eq!(
                                            actual, expected,
                                            "forward mismatch on {text:?}@{pos} delim={} charset={charset:?} \
                                             parts={min_parts}..={max_parts:?} len={min_part_len}..={max_part_len:?} \
                                             trailing={trailing_delim} dense={force_dense}",
                                            delim as char
                                        );
                                    }
                                    let mut bwd = if force_dense {
                                        RunMemo::with_budgets(&charsets, text, 0, 0)
                                    } else {
                                        RunMemo::new(&charsets, text)
                                    };
                                    for &pos in positions.iter().rev() {
                                        let actual = seg.match_end(bytes, pos, &mut bwd);
                                        let expected = reference_delimited_end(
                                            text,
                                            pos,
                                            delim,
                                            &charset,
                                            min_parts,
                                            max_parts,
                                            min_part_len,
                                            max_part_len,
                                            trailing_delim,
                                        );
                                        assert_eq!(
                                            actual, expected,
                                            "backward mismatch on {text:?}@{pos} delim={} charset={charset:?} dense={force_dense}",
                                            delim as char
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn delimited_segment_and_context_rules_preserve_spans_and_overlaps_on_long_runs() {
    let fs_path = compile(vec![rule(
        "fs_path",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "/".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                Seg::Delimited {
                    delim: b'/',
                    charset: Charset::PathSeg,
                    min_parts: 1,
                    max_parts: None,
                    min_part_len: 1,
                    max_part_len: None,
                    trailing_delim: false,
                    capture: false,
                },
            ],
            case_insensitive: false,
            left: Boundary::Exclude(Charset::from_chars(" :/0123456789").unwrap()),
            right: Boundary::None,
        },
    )]);
    let long_path = "/a".repeat(8_000);
    assert_eq!(scrub(&fs_path, &long_path), "***");
    let resolved = fs_path.find_spans(&long_path, true).expect("scan runs");
    assert_eq!(resolved.len(), 1);
    assert_eq!((resolved[0].start, resolved[0].end), (0, long_path.len()));
    // With `max_parts: Some(2)`, shifted starts extend past the prior match
    // and survive unresolved reporting before merging on overlap resolution.
    let capped = compile(vec![rule(
        "fs_path_capped",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "/".to_owned(),
                    case_insensitive: false,
                    capture: false,
                },
                Seg::Delimited {
                    delim: b'/',
                    charset: Charset::PathSeg,
                    min_parts: 1,
                    max_parts: Some(2),
                    min_part_len: 1,
                    max_part_len: None,
                    trailing_delim: false,
                    capture: false,
                },
            ],
            case_insensitive: false,
            left: Boundary::Exclude(Charset::from_chars(" :/0123456789").unwrap()),
            right: Boundary::None,
        },
    )]);
    let raw = capped.find_spans("/a/b/c/d", false).expect("scan runs");
    let bounds: Vec<(usize, usize)> = raw.iter().map(|s| (s.start, s.end)).collect();
    assert_eq!(bounds, vec![(0, 4), (2, 6), (4, 8)]);
    assert_eq!(scrub(&capped, "/a/b/c/d"), "***");

    let ctx = compile(vec![rule(
        "ctx",
        RuleSpecKind::Context {
            phrases: vec!["a".to_owned()],
            value_segments: vec![Seg::Delimited {
                delim: b'/',
                charset: Charset::PathSeg,
                min_parts: 1,
                max_parts: None,
                min_part_len: 1,
                max_part_len: None,
                trailing_delim: false,
                capture: false,
            }],
            sep_chars: "/".to_owned(),
            max_sep_bytes: 1,
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
            target: RedactTarget::Value,
        },
    )]);
    let long_ctx = "a/".repeat(16_000);
    assert_eq!(scrub(&ctx, &long_ctx), "a/***/");
    let ctx_resolved = ctx.find_spans(&long_ctx, true).expect("scan runs");
    assert_eq!(ctx_resolved.len(), 1);
    assert_eq!(
        (ctx_resolved[0].start, ctx_resolved[0].end),
        (0, long_ctx.len() - 1)
    );

    // Overlapping-delimiter case: delim inside charset with max_part_len set.
    let overlap = compile(vec![rule(
        "dashes",
        RuleSpecKind::Segment {
            segments: vec![Seg::Delimited {
                delim: b'-',
                charset: Charset::Token,
                min_parts: 2,
                max_parts: None,
                min_part_len: 1,
                max_part_len: Some(2),
                trailing_delim: false,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    )]);
    let dashes = "-".repeat(12_000);
    assert_eq!(scrub(&overlap, &dashes), "***");
}

/// A `Delimited` segment over one geometry, for the memo tests.
fn delimited(
    delim: u8,
    charset: Charset,
    min_parts: usize,
    max_parts: Option<usize>,
    min_part_len: usize,
    max_part_len: Option<usize>,
    trailing_delim: bool,
) -> Seg {
    Seg::Delimited {
        delim,
        charset,
        min_parts,
        max_parts,
        min_part_len,
        max_part_len,
        trailing_delim,
        capture: false,
    }
}

fn compiled_charset(charset: &Charset) -> CompiledCharset {
    CompiledCharset::compile(charset, "test charset").expect("test charset is valid")
}

fn compiled_seg(seg: &Seg) -> CompiledSeg {
    let mut remaining = MAX_SEGMENTS;
    let mut spec_bytes = 0usize;
    compile_seg(
        seg.clone(),
        "segments[0]",
        false,
        &mut remaining,
        &mut spec_bytes,
    )
    .expect("test segment is valid")
}

fn compiled_delimited(
    delim: u8,
    charset: &Charset,
    min_parts: usize,
    max_parts: Option<usize>,
    min_part_len: usize,
    max_part_len: Option<usize>,
    trailing_delim: bool,
) -> CompiledSeg {
    compiled_seg(&delimited(
        delim,
        charset.clone(),
        min_parts,
        max_parts,
        min_part_len,
        max_part_len,
        trailing_delim,
    ))
}

/// [`reference_delimited_end`] for a `Delimited` segment: the unmemoized
/// oracle every memoized answer is compared against.
fn delimited_oracle(seg: &CompiledSeg, text: &str, pos: usize) -> Option<usize> {
    let CompiledSeg::Delimited {
        delim,
        charset,
        min_parts,
        max_parts,
        min_part_len,
        max_part_len,
        trailing_delim,
        ..
    } = seg
    else {
        panic!("expected a delimited segment");
    };
    reference_delimited_end(
        text,
        pos,
        *delim,
        charset,
        *min_parts,
        *max_parts,
        *min_part_len,
        *max_part_len,
        *trailing_delim,
    )
}

fn delimited_charset(seg: &CompiledSeg) -> CompiledCharset {
    match seg {
        CompiledSeg::Delimited { charset, .. } => *charset,
        _ => panic!("expected a delimited segment"),
    }
}

/// The probe orders one scan can produce over a text: ascending,
/// descending, oscillation back onto the previous position (a `Repeat`
/// walking a run and a delimited value), and repeated end-of-text probes.
fn probe_orders(len: usize) -> Vec<(&'static str, Vec<usize>)> {
    let mut oscillating = Vec::with_capacity(2 * (len + 1));
    let mut eof = Vec::with_capacity(2 * (len + 1));
    for pos in 0..=len {
        oscillating.push(pos);
        oscillating.push(pos.saturating_sub(1));
        eof.push(len);
        eof.push(pos);
    }
    vec![
        ("forward", (0..=len).collect()),
        ("backward", (0..=len).rev().collect()),
        ("oscillating", oscillating),
        ("eof", eof),
    ]
}

/// Geometries whose every probe order stays below the 4096-byte floor: a
/// short document must answer from the sparse slots alone and never pay a
/// dense table.
fn short_delimited_cases() -> Vec<(&'static str, CompiledSeg)> {
    vec![
        (
            "a/b/c/d/e/f/g",
            compiled_delimited(b'/', &Charset::PathSeg, 1, None, 1, None, false),
        ),
        (
            "ab-cd-ef-gh-ij",
            compiled_delimited(b'-', &Charset::Token, 1, Some(2), 1, Some(2), true),
        ),
        (
            "12.34.56.78",
            compiled_delimited(b'.', &Charset::Digits, 2, None, 1, Some(2), true),
        ),
        (
            "x--y--z--w",
            compiled_delimited(b'-', &Charset::Token, 1, None, 1, Some(2), false),
        ),
    ]
}

#[test]
fn index_buf_packs_and_widens_the_same_indices() {
    // The packed backing is what a dense memo uses below `u32::MAX` bytes;
    // the wide one takes over above it. Both spell the same table, and the
    // absent-index sentinel survives the packing.
    for compact in [true, false] {
        let mut table = IndexBuf::new(3, NO_INDEX, compact);
        assert_eq!(table.get(0), NO_INDEX);
        assert_eq!(table.get(3), NO_INDEX, "an out-of-range read is absent");
        table.set(1, 42);
        table.push(7);
        assert_eq!(table.len(), 4);
        assert_eq!(table.get(1), 42);
        assert_eq!(table.get(3), 7);
    }
}

#[test]
fn short_delimited_memos_stay_exact_across_candidate_orders() {
    for (text, seg) in short_delimited_cases() {
        let charsets = [delimited_charset(&seg)];
        for (order, probes) in probe_orders(text.len()) {
            let mut memo = RunMemo::new(&charsets, text);
            for &pos in &probes {
                assert_eq!(
                    seg.match_end(text.as_bytes(), pos, &mut memo),
                    delimited_oracle(&seg, text, pos),
                    "{order} probe at {pos} of {text:?}"
                );
            }
        }
    }
}

#[test]
fn zero_budget_memos_stay_exact_across_adversarial_candidate_orders() {
    for (text, seg) in short_delimited_cases() {
        let charsets = [delimited_charset(&seg)];
        for (order, probes) in probe_orders(text.len()) {
            let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
            for &pos in &probes {
                assert_eq!(
                    seg.match_end(text.as_bytes(), pos, &mut memo),
                    delimited_oracle(&seg, text, pos),
                    "{order} probe at {pos} of {text:?}"
                );
            }
        }
    }
}

#[test]
fn dense_delimited_memos_stay_exact_and_complete_on_long_runs() {
    // Both dense shapes on hostile long runs. The overlapping one is one
    // constant-stride chain (`-` is in `token`, so every part runs to the
    // cap); the disjoint one is one chain over the whole text. The
    // differential pair compares the default-budget memo against an
    // unbounded sparse memo at sampled positions; the every-position sweep
    // then proves the dense table answers the whole run without a
    // per-position sparse walk.
    let cases = [
        // Dense run table (~4N) plus the overlap suffix count table (~4N).
        (
            "overlap",
            "-".repeat(100_000),
            compiled_delimited(b'-', &Charset::Token, 2, None, 1, Some(4), false),
            7usize,
        ),
        // Dense run table (~4N), disjoint nodes (~4N), ends (~4N), and
        // one chain_last entry per two input bytes (~2N).
        (
            "disjoint",
            "a/".repeat(50_000),
            compiled_delimited(b'/', &Charset::PathSeg, 2, None, 1, None, false),
            13usize,
        ),
    ];
    for (label, text, seg, minimum_alloc_factor) in cases {
        let bytes = text.as_bytes();
        let charsets = [delimited_charset(&seg)];
        let positions: Vec<usize> = (0..=text.len()).step_by(997).collect();
        let mut sparse = RunMemo::with_budgets(&charsets, &text, usize::MAX, usize::MAX);
        let expected: Vec<Option<usize>> = positions
            .iter()
            .map(|&pos| seg.match_end(bytes, pos, &mut sparse))
            .collect();

        let mut memo = RunMemo::new(&charsets, &text);
        #[cfg(feature = "python")]
        let ((), dense_build) = crate::counting_alloc::measure_allocations(|| {
            for (&pos, &want) in positions.iter().zip(&expected) {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    want,
                    "forward probe at {pos}"
                );
            }
        });
        #[cfg(not(feature = "python"))]
        let _ = minimum_alloc_factor;
        #[cfg(not(feature = "python"))]
        for (&pos, &want) in positions.iter().zip(&expected) {
            assert_eq!(
                seg.match_end(bytes, pos, &mut memo),
                want,
                "forward probe at {pos}"
            );
        }
        #[cfg(feature = "python")]
        assert!(
            dense_build.bytes >= minimum_alloc_factor * text.len(),
            "{label}: dense build allocated only {} bytes for {} input bytes; \
             expected at least {minimum_alloc_factor} bytes per input byte: {dense_build:?}",
            dense_build.bytes,
            text.len()
        );
        let (_, slot) = memo
            .delimited
            .first()
            .expect("the budget-crossing probe must create a delimited slot");
        match slot {
            DelimitedSlot::Overlap(dense) => assert!(
                dense.count.capacity() <= text.len() + 1,
                "{label}: overlap suffix over-allocated {} for {} bytes",
                dense.count.capacity(),
                text.len()
            ),
            DelimitedSlot::Disjoint(dense) => {
                assert!(
                    dense.node.capacity() <= text.len() + 1,
                    "{label}: disjoint node table over-allocated {} for {} bytes",
                    dense.node.capacity(),
                    text.len()
                );
                assert!(
                    dense.ends.capacity() <= text.len(),
                    "{label}: disjoint ends table over-allocated {} for {} bytes",
                    dense.ends.capacity(),
                    text.len()
                );
                assert!(
                    dense.chain_last.capacity() <= text.len() + 1,
                    "{label}: disjoint chain_last table over-allocated {} for {} bytes",
                    dense.chain_last.capacity(),
                    text.len()
                );
            }
            DelimitedSlot::Sparse { .. } => {
                panic!("{label}: the budget-crossing probe must promote the delimited slot")
            }
        }
        let dense_run = memo.runs.slots[0]
            .dense()
            .expect("the budget-crossing probe must promote the run table");
        assert!(
            dense_run.capacity() <= text.len() + 1,
            "{label}: dense run table over-allocated {} for {} bytes",
            dense_run.capacity(),
            text.len()
        );
        #[cfg(feature = "python")]
        let ((), dense_reuse) = crate::counting_alloc::measure_allocations(|| {
            for (&pos, &want) in positions.iter().zip(&expected).rev() {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    want,
                    "backward probe at {pos}"
                );
            }
        });
        #[cfg(not(feature = "python"))]
        for (&pos, &want) in positions.iter().zip(&expected).rev() {
            assert_eq!(
                seg.match_end(bytes, pos, &mut memo),
                want,
                "backward probe at {pos}"
            );
        }
        #[cfg(feature = "python")]
        assert_eq!(
            dense_reuse.calls, 0,
            "the dense delimited table was rebuilt on later probes: {dense_reuse:?}"
        );
        for pos in 0..=text.len() {
            if let Some(end) = seg.match_end(bytes, pos, &mut memo) {
                assert!(end > pos && end <= text.len(), "bad end at {pos}");
            }
        }
    }
}

#[test]
fn a_tiny_delimited_budget_still_answers_the_trailing_delimiter() {
    let text = "a/a";
    let seg = compiled_delimited(b'/', &Charset::PathSeg, 1, None, 1, None, false);
    let charsets = [compiled_charset(&Charset::PathSeg)];
    let mut memo = RunMemo::with_budgets(&charsets, text, usize::MAX, 1);

    assert_eq!(seg.match_end(text.as_bytes(), 0, &mut memo), Some(3));
}

#[test]
fn dense_delimited_tables_match_the_oracle_on_every_short_text() {
    // Exhaustive over a three-symbol alphabet: every adjacency of valid,
    // too-short and capped parts, every delimiter/part-byte overlap, and
    // every `min_parts`/`max_parts`/`trailing_delim` slice that a curated
    // text can miss. `-` is in `token` (so the delimiter is a part byte) and
    // `/` is not, so both dense shapes are covered by one alphabet.
    let mut texts: Vec<String> = vec![String::new()];
    let mut frontier: Vec<String> = vec![String::new()];
    for _ in 0..5 {
        let mut next = Vec::new();
        for prefix in &frontier {
            for symbol in ['a', '/', '-'] {
                let mut text = prefix.clone();
                text.push(symbol);
                next.push(text);
            }
        }
        texts.extend(next.iter().cloned());
        frontier = next;
    }
    // Every geometry over the one part charset that keeps one delimiter as a
    // part byte and the other outside it, minus the combinations compile
    // refuses.
    let mut geometries = Vec::new();
    for delim in *b"/-" {
        for min_parts in [1usize, 2] {
            for max_parts in [None, Some(1), Some(2)] {
                for min_part_len in [1usize, 2] {
                    for max_part_len in [None, Some(1), Some(2)] {
                        if max_part_len.is_some_and(|cap| cap < min_part_len)
                            || max_parts.is_some_and(|cap| cap < min_parts)
                        {
                            continue;
                        }
                        for trailing_delim in [false, true] {
                            geometries.push(compiled_delimited(
                                delim,
                                &Charset::Token,
                                min_parts,
                                max_parts,
                                min_part_len,
                                max_part_len,
                                trailing_delim,
                            ));
                        }
                    }
                }
            }
        }
    }
    let charsets = [compiled_charset(&Charset::Token)];
    for text in &texts {
        let bytes = text.as_bytes();
        for seg in &geometries {
            let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
            for pos in 0..=text.len() {
                assert_eq!(
                    seg.match_end(bytes, pos, &mut memo),
                    delimited_oracle(seg, text, pos),
                    "{text:?}@{pos} with {seg:?}"
                );
            }
            if let Some((_, DelimitedSlot::Disjoint(dense))) = memo.delimited.first() {
                assert!(
                    dense.ends.capacity() <= text.len(),
                    "geometric growth over-allocates {text:?} with {seg:?}"
                );
                assert!(
                    dense.node.capacity() <= text.len() + 1,
                    "node table over-allocates {text:?} with {seg:?}"
                );
                assert!(
                    dense.chain_last.capacity() <= text.len() + 1,
                    "chain_last table over-allocates {text:?} with {seg:?}"
                );
            }
            if let Some((_, DelimitedSlot::Overlap(dense))) = memo.delimited.first() {
                assert!(
                    dense.count.capacity() <= text.len() + 1,
                    "count table over-allocates {text:?} with {seg:?}"
                );
            }
        }
    }
}

#[test]
fn run_memo_dense_table_answers_every_position_like_the_reference() {
    let custom = Charset::from_chars("ab-").expect("ASCII custom class");
    let texts = [
        "a-b_c 12\t\u{e9}-\u{e9},ab",
        "x1/y2.z3 .. a",
        "\u{e9}\u{e9} -- aa  ",
        "",
        "----",
    ];
    for text in texts {
        let bytes = text.as_bytes();
        let positions: Vec<usize> = text
            .char_indices()
            .map(|(index, _)| index)
            .chain([text.len()])
            .collect();
        for charset in [
            Charset::Token,
            Charset::Digits,
            Charset::NonWsDelim,
            custom.clone(),
        ] {
            let charset = compiled_charset(&charset);
            let charsets = [charset];
            for budget in [usize::MAX, 0] {
                let mut memo = RunMemo::with_budgets(&charsets, text, budget, usize::MAX);
                for &pos in &positions {
                    assert_eq!(
                        memo.end(&charset, pos),
                        run_end(text, bytes, pos, &charset),
                        "forward run end at {pos} of {text:?}"
                    );
                }
                for &pos in positions.iter().rev() {
                    assert_eq!(
                        memo.end(&charset, pos),
                        run_end(text, bytes, pos, &charset),
                        "backward run end at {pos} of {text:?}"
                    );
                }
            }
        }
    }
}

#[test]
fn an_empty_retreat_answers_isolated_runs_exactly() {
    let text = "a!bcdef";
    let alpha = compiled_charset(&Charset::Alpha);
    let charsets = [alpha];
    let mut memo = RunMemo::with_budgets(&charsets, text, usize::MAX, usize::MAX);
    assert_eq!(memo.end(&alpha, 2), text.len());

    // The disconnected empty run before the cached one has no answer worth
    // caching, and a later query inside the original run still gets its
    // full extent.
    assert_eq!(memo.end(&alpha, 1), 1);
    assert_eq!(memo.end(&alpha, 4), text.len());
}

#[test]
fn non_ascii_delimiter_bytes_keep_the_reference_walk() {
    // `Seg::validate` permits a non-ASCII `u8` delimiter even though every
    // binding surface rejects one, so the memo must not build a table whose
    // continuation and stride reasoning assumes an ASCII delimiter byte.
    let texts = [
        "a\u{e9}b/c/d",
        "\u{e9}\u{e9}/\u{e9}x",
        "aa/\u{e9}\u{e9}/bb",
        "\u{e9}-\u{e9}-\u{e9}",
    ];
    for text in texts {
        let bytes = text.as_bytes();
        for delim in [0xC3u8, 0xA9, 0x80] {
            for charset in [Charset::Token, Charset::PathSeg] {
                let charset = compiled_charset(&charset);
                let charsets = [charset];
                for max_part_len in [None, Some(2)] {
                    let seg = CompiledSeg::Delimited {
                        delim,
                        charset,
                        min_parts: 1,
                        max_parts: None,
                        min_part_len: 1,
                        max_part_len,
                        trailing_delim: true,
                        capture: false,
                    };
                    for (order, probes) in probe_orders(text.len()) {
                        let mut memo = RunMemo::with_budgets(&charsets, text, 0, 0);
                        for &pos in &probes {
                            assert_eq!(
                                seg.match_end(bytes, pos, &mut memo),
                                delimited_oracle(&seg, text, pos),
                                "{order} probe at {pos} of {text:?} delim={delim:#04x} \
                                 charset={charset:?} max_part_len={max_part_len:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn non_ascii_delimiter_bytes_do_not_slice_unicode_runs_inside_scalars() {
    for max_parts in [None, Some(1)] {
        let redactor = compile(vec![rule(
            "unicode_delimited",
            RuleSpecKind::Segment {
                segments: vec![delimited(
                    0xE2,
                    Charset::NonWsDelim,
                    1,
                    max_parts,
                    1,
                    Some(1),
                    true,
                )],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )]);

        assert_eq!(scrub(&redactor, "a€b"), "***€***");
    }
}

#[test]
fn non_ascii_delimiter_before_whitespace_preserves_char_boundaries() {
    for max_parts in [None, Some(1)] {
        let redactor = compile(vec![rule(
            "unicode_whitespace_delimited",
            RuleSpecKind::Segment {
                segments: vec![delimited(
                    0xC2,
                    Charset::NonWsDelim,
                    1,
                    max_parts,
                    1,
                    Some(1),
                    true,
                )],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )]);

        assert_eq!(scrub(&redactor, "a b"), "*** ***");
    }
}

#[test]
fn composite_segment_walks_stay_exact_across_probe_orders_and_budgets() {
    // The two shapes that bounce between a run slot and a delimited slot:
    // a `Repeat` re-asks its item's run at every separator, and a segment
    // sequence asks a run and a delimited chain at the same start. The
    // unbounded sparse memo is the reference here — the oracle tests above
    // pin the sparse walk for each geometry, so this pins the dense tables
    // to it for the composite shapes that have no closed-form oracle.
    let text = "12/34/56 78-90-12 34/56 xyz-abcd-ab-abcde 56/78/90".repeat(4);
    let bytes = text.as_bytes();
    let segments = vec![
        compiled_seg(&run(Charset::Digits, 1, Some(2))),
        compiled_delimited(b'/', &Charset::Digits, 1, Some(2), 1, None, false),
    ];
    let repeated = compiled_seg(&Seg::Repeat {
        item: Box::new(Seg::Run {
            charset: Charset::Alpha,
            min: 1,
            max: Some(3),
            maximal: true,
            capture: false,
        }),
        min: 1,
        max: 4,
        sep: Some("-".to_owned()),
        capture: false,
    });
    let charsets: Vec<CompiledCharset> = [
        Charset::Digits,
        Charset::Alpha,
        Charset::PathSeg,
        Charset::Token,
    ]
    .iter()
    .map(compiled_charset)
    .collect();
    let mut probes: Vec<usize> = Vec::new();
    for (_, order) in probe_orders(text.len()) {
        probes.extend(order);
    }
    // A `context` rule asks its value segments at `phrase_end + separator`,
    // so a longer separator followed by a shorter one walks the value start
    // backwards over positions it already visited.
    for trigger in 0..text.len() {
        for separator in [6usize, 1, 5, 2, 4, 3] {
            probes.push((trigger + separator).min(text.len()));
        }
    }
    let mut sparse = RunMemo::with_budgets(&charsets, &text, usize::MAX, usize::MAX);
    let expected = probes
        .iter()
        .map(|&pos| match_segments(&segments, bytes, pos, &mut sparse))
        .collect::<Vec<_>>();
    let repeated_expected: Vec<Option<usize>> = probes
        .iter()
        .map(|&pos| repeated.match_end(bytes, pos, &mut sparse))
        .collect();

    for budget in [0, text.len(), usize::MAX] {
        let mut memo = RunMemo::with_budgets(&charsets, &text, budget, budget);
        for (&pos, want) in probes.iter().zip(&expected) {
            assert_eq!(
                match_segments(&segments, bytes, pos, &mut memo),
                *want,
                "segment walk at {pos} with budget {budget}"
            );
        }
        for (&pos, want) in probes.iter().zip(&repeated_expected) {
            assert_eq!(
                repeated.match_end(bytes, pos, &mut memo),
                *want,
                "repeat walk at {pos} with budget {budget}"
            );
        }
    }
}

fn assert_charset_refused(spec: RuleSpec, name: &str, field: &str, bad: &str) {
    let err = CompiledRedactor::compile(vec![spec], None, None)
        .err()
        .expect("an invalid custom charset must be refused");
    assert_eq!(err.kind(), RedactorErrorKind::Refused, "{bad:?}: {err:?}");
    assert!(
        err.message().contains(name),
        "refusal {err:?} for {bad:?} does not name rule {name:?}"
    );
    assert!(
        err.message().contains(field),
        "refusal {err:?} for {bad:?} does not name field {field:?}"
    );
}

#[test]
fn directly_constructed_invalid_custom_charsets_fail_closed() {
    for bad in [String::new(), "é".to_owned(), "oké".to_owned()] {
        let custom = || Charset::Custom(bad.clone());
        let run_seg = |charset: Charset| Seg::Run {
            charset,
            min: 1,
            max: None,
            maximal: true,
            capture: false,
        };
        let delimited_seg = |charset: Charset| Seg::Delimited {
            delim: b'.',
            charset,
            min_parts: 1,
            max_parts: None,
            min_part_len: 1,
            max_part_len: None,
            trailing_delim: false,
            capture: false,
        };
        let prefix =
            |tail_charset: Charset, left: Boundary, right: Boundary| RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 1,
                max_tail: None,
                maximal: true,
                tail_charset,
                case_insensitive: false,
                left,
                right,
                escape_carveouts: false,
            };
        let segment = |segments: Vec<Seg>, left: Boundary, right: Boundary| RuleSpecKind::Segment {
            segments,
            case_insensitive: false,
            left,
            right,
        };
        let context =
            |value_segments: Vec<Seg>, left: Boundary, right: Boundary| RuleSpecKind::Context {
                phrases: vec!["key".to_owned()],
                value_segments,
                sep_chars: ":".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: false,
                left,
                right,
                target: RedactTarget::Value,
            };
        let literals = |left: Boundary, right: Boundary| RuleSpecKind::Literals {
            literals: vec!["secret".to_owned()],
            case_insensitive: false,
            left,
            right,
        };

        assert_charset_refused(
            rule(
                "bad_prefix_tail",
                prefix(custom(), Boundary::None, Boundary::None),
            ),
            "bad_prefix_tail",
            "tail_charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_prefix_left",
                prefix(Charset::Token, Boundary::Exclude(custom()), Boundary::None),
            ),
            "bad_prefix_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_prefix_right",
                prefix(Charset::Token, Boundary::None, Boundary::Exclude(custom())),
            ),
            "bad_prefix_right",
            "right exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_run",
                segment(vec![run_seg(custom())], Boundary::None, Boundary::None),
            ),
            "bad_segment_run",
            "segments[0].charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_delimited",
                segment(
                    vec![delimited_seg(custom())],
                    Boundary::None,
                    Boundary::None,
                ),
            ),
            "bad_segment_delimited",
            "segments[0].charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_repeat",
                segment(
                    vec![Seg::Repeat {
                        item: Box::new(run_seg(custom())),
                        min: 1,
                        max: 2,
                        sep: None,
                        capture: false,
                    }],
                    Boundary::None,
                    Boundary::None,
                ),
            ),
            "bad_segment_repeat",
            "segments[0].item.charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_left",
                segment(
                    vec![run_seg(Charset::Token)],
                    Boundary::Exclude(custom()),
                    Boundary::None,
                ),
            ),
            "bad_segment_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_segment_right",
                segment(
                    vec![run_seg(Charset::Token)],
                    Boundary::None,
                    Boundary::Exclude(custom()),
                ),
            ),
            "bad_segment_right",
            "right exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_value",
                context(vec![run_seg(custom())], Boundary::None, Boundary::None),
            ),
            "bad_context_value",
            "value_segments[0].charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_repeat",
                context(
                    vec![Seg::Repeat {
                        item: Box::new(run_seg(custom())),
                        min: 1,
                        max: 2,
                        sep: None,
                        capture: false,
                    }],
                    Boundary::None,
                    Boundary::None,
                ),
            ),
            "bad_context_repeat",
            "value_segments[0].item.charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_left",
                context(
                    vec![run_seg(Charset::Token)],
                    Boundary::Exclude(custom()),
                    Boundary::None,
                ),
            ),
            "bad_context_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_context_right",
                context(
                    vec![run_seg(Charset::Token)],
                    Boundary::None,
                    Boundary::Exclude(custom()),
                ),
            ),
            "bad_context_right",
            "right exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_literals_left",
                literals(Boundary::Exclude(custom()), Boundary::None),
            ),
            "bad_literals_left",
            "left exclude charset",
            &bad,
        );
        assert_charset_refused(
            rule(
                "bad_literals_right",
                literals(Boundary::None, Boundary::Exclude(custom())),
            ),
            "bad_literals_right",
            "right exclude charset",
            &bad,
        );
    }
}

#[test]
fn valid_custom_and_named_charsets_preserve_matches_across_scan_apis() {
    let all_ascii: String = (0u8..128).map(char::from).collect();
    assert!(Charset::from_chars(&all_ascii).is_some());
    // Rule name, default label, default `***` replacement, and the `sk-`
    // prefix are charged beside the repeated charset, so this fills the
    // budget as closely as a whole three-byte spelling allows.
    let repeated = "ab-".repeat((MAX_SPEC_BYTES - 12) / 3);
    struct Case {
        label: &'static str,
        charset: Charset,
        text: &'static str,
        expected: &'static str,
        spans: Vec<(usize, usize)>,
    }
    let cases = [
        Case {
            label: "named",
            charset: Charset::Token,
            text: "x sk-ab.cd",
            expected: "x ***.cd",
            spans: vec![(2, 7)],
        },
        Case {
            label: "small_custom",
            charset: Charset::from_chars("ab-").expect("ascii custom"),
            text: "x sk-ab.cd",
            expected: "x ***.cd",
            spans: vec![(2, 7)],
        },
        Case {
            label: "repeated_custom",
            charset: Charset::Custom(repeated),
            text: "x sk-ab.cd",
            expected: "x ***.cd",
            spans: vec![(2, 7)],
        },
        Case {
            label: "full_ascii_custom",
            charset: Charset::Custom(all_ascii.clone()),
            text: "x sk-ab.cd",
            expected: "x ***d",
            spans: vec![(2, 9)],
        },
    ];
    for Case {
        label,
        charset: tail_charset,
        text,
        expected,
        spans: expected_spans,
    } in cases
    {
        let redactor = compile(vec![rule(
            "tag",
            RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 2,
                max_tail: Some(4),
                maximal: true,
                tail_charset,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                escape_carveouts: false,
            },
        )]);
        assert_eq!(scrub(&redactor, text), expected, "{label} scrub");
        let spans = redactor.find_spans(text, true).expect("spans resolve");
        assert_eq!(geometry(&spans), expected_spans, "{label} spans");
        let report = redactor.scrub_report(text).expect("report runs");
        assert_eq!(report.text, expected, "{label} report text");
        assert_eq!(
            report.counts,
            vec![("tag".to_owned(), 1)],
            "{label} report counts"
        );
        assert_eq!(
            geometry(&report.spans),
            expected_spans,
            "{label} report spans"
        );
        let folded = redactor
            .scrub_folded(text, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scrub runs");
        assert_eq!(folded.as_ref(), expected, "{label} folded scrub");
        let folded_spans = redactor
            .find_spans_folded(text, fold_impl::Mode::AsciiPrintable, false, None, true)
            .expect("folded spans resolve");
        assert_eq!(
            geometry(&folded_spans),
            expected_spans,
            "{label} folded spans"
        );
    }

    let controls = compile(vec![rule(
        "controls",
        RuleSpecKind::Prefix {
            prefixes: vec!["sk-".to_owned()],
            min_tail: 1,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Custom(all_ascii),
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
            escape_carveouts: false,
        },
    )]);
    assert_eq!(scrub(&controls, "sk-\u{1}\u{7f}"), "***");
    assert_eq!(scrub(&controls, "sk-a\u{e9}b"), "***\u{e9}b");
}

#[test]
fn custom_charset_charges_the_spec_budget_before_bitmap_deduplication() {
    // One-byte rule name + its default label + the default literal `***`.
    let overhead = 1 + 1 + 3;
    let at_budget = "a".repeat(MAX_SPEC_BYTES - overhead);
    let redactor = compile(vec![rule(
        "b",
        RuleSpecKind::Segment {
            segments: vec![Seg::Run {
                charset: Charset::Custom(at_budget),
                min: 1,
                max: None,
                maximal: true,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    )]);
    assert_eq!(scrub(&redactor, "aaa"), "***");

    let over_budget = "a".repeat(MAX_SPEC_BYTES - overhead + 1);
    let err = CompiledRedactor::compile(
        vec![rule(
            "b",
            RuleSpecKind::Segment {
                segments: vec![Seg::Run {
                    charset: Charset::Custom(over_budget),
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: false,
                }],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        )],
        None,
        None,
    )
    .err()
    .expect("one byte past the spec budget must be refused");
    assert_eq!(err.kind(), RedactorErrorKind::Refused);
    assert!(err.message().contains("budget"), "{}", err.message());
}

// --- fail-closed specs --------------------------------------------------

fn refuses(specs: Vec<RuleSpec>) -> String {
    CompiledRedactor::compile(specs, None, None)
        .err()
        .expect("spec must be refused")
        .message()
        .to_owned()
}

#[test]
fn invalid_specs_fail_closed() {
    let mut masked_builtin = rule(
        "builtin",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Log(LogRule::UriUserinfo),
        },
    );
    masked_builtin.replace = Some(Replace::MaskCapture("***".to_owned()));
    assert!(refuses(vec![masked_builtin]).contains("mask_capture"));

    let mut validated_builtin = rule(
        "builtin",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::Log(LogRule::JwtTokens),
        },
    );
    validated_builtin.validator = Some(Validator::HasDigit);
    assert!(refuses(vec![validated_builtin]).contains("validator"));

    let two_captures = rule(
        "two",
        RuleSpecKind::Segment {
            segments: vec![
                Seg::Literal {
                    value: "a".to_owned(),
                    case_insensitive: false,
                    capture: true,
                },
                Seg::Literal {
                    value: "b".to_owned(),
                    case_insensitive: false,
                    capture: true,
                },
            ],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    assert!(refuses(vec![two_captures]).contains("capture"));

    let mut newline_sep = context("ctx", &["x"], vec![run(Charset::Token, 1, None)]);
    if let RuleSpecKind::Context { sep_chars, .. } = &mut newline_sep.kind {
        *sep_chars = " \n".to_owned();
    }
    assert!(refuses(vec![newline_sep]).contains("sep_chars"));

    let mut bad_template = prefix("sk", &["sk-"], 4);
    bad_template.replace = Some(Replace::Template("{nope}".to_owned()));
    assert!(refuses(vec![bad_template]).contains("placeholder"));

    let empty_prefix = rule(
        "empty",
        RuleSpecKind::Prefix {
            prefixes: vec![String::new()],
            min_tail: 1,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Token,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    assert!(refuses(vec![empty_prefix]).contains("non-empty"));

    let mut too_many = Vec::new();
    for index in 0..=MAX_RULES {
        too_many.push(prefix(&format!("r{index}"), &["sk-"], 4));
    }
    assert!(refuses(too_many).contains("too many rules"));

    let mut unbounded = Vec::new();
    for index in 0..40 {
        let mut spec = prefix(&format!("r{index}"), &["sk-"], 4);
        spec.replace = Some(Replace::Literal("x".repeat(2048)));
        unbounded.push(spec);
    }
    assert!(refuses(unbounded).contains("budget"));

    let mut nested = Seg::Literal {
        value: "a".to_owned(),
        case_insensitive: false,
        capture: false,
    };
    for _ in 0..MAX_SEGMENTS {
        nested = Seg::Repeat {
            item: Box::new(nested),
            min: 1,
            max: 1,
            sep: None,
            capture: false,
        };
    }
    let nested = rule(
        "nested",
        RuleSpecKind::Segment {
            segments: vec![nested],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    assert!(refuses(vec![nested]).contains("including nested repeat items"));
}

#[test]
fn validators_are_the_closed_set_and_compute_their_checksums() {
    assert_eq!(Validator::NAMES.len(), 9);
    for name in Validator::NAMES {
        assert!(Validator::from_name(name).is_some(), "{name}");
    }
    assert!(Validator::from_name("regex").is_none());
    assert!(Validator::UsAbaRouting.validate("021000021"));
    assert!(!Validator::UsAbaRouting.validate("021000022"));
    assert!(Validator::UsNpiLuhn.validate("1234567893"));
    assert!(!Validator::UsNpiLuhn.validate("1234567890"));
    assert!(Validator::GeoCoordinates.validate("37.7749, -122.4194"));
    assert!(!Validator::GeoCoordinates.validate("95.1234, 10.1234"));
    assert!(Validator::CalendarDate.validate("02/29/2024"));
    assert!(!Validator::CalendarDate.validate("02/29/2023"));
    assert!(Validator::CalendarDate.validate("13/01/2024"));
    assert!(Validator::HasDigit.validate("abc1"));
    assert!(!Validator::HasDigit.validate("abc"));
    assert!(Validator::Luhn.validate("4111-1111-1111-1111"));
}

/// The pre-refactor NPI validator, kept as the parity oracle for the
/// allocation-free stack implementation.
fn reference_npi_luhn(candidate: &str) -> bool {
    if candidate.len() != 10 || candidate.bytes().any(|b| !b.is_ascii_digit()) {
        return false;
    }
    let mut prefixed = String::with_capacity(15);
    prefixed.push_str("80840");
    prefixed.push_str(candidate);
    pii_impl::luhn(&prefixed)
}

/// The pre-refactor calendar-date validator, kept as the parity oracle for
/// the allocation-free split iteration.
fn reference_calendar_date(candidate: &str) -> bool {
    if candidate.len() > 14 {
        return false;
    }
    let parts: Vec<&str> = candidate.split(['/', '-']).map(str::trim).collect();
    if parts.len() != 3 {
        return false;
    }
    let mut nums = [0u32; 3];
    for (slot, part) in nums.iter_mut().zip(&parts) {
        if part.is_empty() || part.len() > 4 || part.bytes().any(|b| !b.is_ascii_digit()) {
            return false;
        }
        let Ok(value) = part.parse::<u32>() else {
            return false;
        };
        *slot = value;
    }
    let [a, b, year] = nums;
    valid_ymd(year, b, a) || valid_ymd(year, a, b)
}

#[test]
fn npi_validator_matches_reference_across_lengths_and_non_digits() {
    let mut cases: Vec<String> = vec![
        String::new(),
        "1".to_owned(),
        "123456789".to_owned(),
        "12345678930".to_owned(),
        "1234567893".to_owned(),
        "1234567890".to_owned(),
        "123-45-6789".to_owned(),
        " 123456789".to_owned(),
        "123456789 ".to_owned(),
        "123456789a".to_owned(),
        "12345678\u{e9}9".to_owned(),
        "123456789\u{e9}".to_owned(),
        "\u{660}234567893".to_owned(),
    ];
    for length in 0..=12usize {
        cases.push("0".repeat(length));
        cases.push("9".repeat(length));
        cases.push(format!("{}3", "0".repeat(length)));
    }
    for seed in 0..2_000u64 {
        let digits = seed.wrapping_mul(2_654_435_761) % 10_000_000_000;
        cases.push(format!("{digits:010}"));
    }
    for candidate in &cases {
        assert_eq!(
            Validator::UsNpiLuhn.validate(candidate),
            reference_npi_luhn(candidate),
            "NPI parity for {candidate:?}"
        );
    }
}

#[test]
fn calendar_date_matches_reference_across_delimiters_whitespace_and_leap_years() {
    let cases = [
        "",
        "12",
        "1234",
        "1/2",
        "1/2/3",
        "12/31/2024",
        "31/12/2024",
        "12-31-2024",
        "31-12-2024",
        "2024-12-31",
        "2024/12/31",
        "2/29/2024",
        "2/29/2023",
        "29/2/2024",
        "29/2/1900",
        "29/2/2000",
        "02/29/2024",
        "02/29/2023",
        "13/01/2024",
        "31/04/2024",
        "30/04/2024",
        "00/01/2024",
        "01/00/2024",
        "01/01/0000",
        " 12 / 31 / 2024 ",
        "\t12/31/2024\n",
        "\u{a0}2/29/2024",
        "2/29/\u{2003}2024",
        "12/31/2024 ",
        " 12/31/2024",
        "12/31/2024/",
        "/12/31/2024",
        "1/2/3/4",
        "12/31",
        "12/31/20245",
        "12/31/202",
        "12.31.2024",
        "12,31,2024",
        "12_31_2024",
        "12/31/????",
        "12/31/\u{662}\u{660}\u{662}\u{664}",
        "12/31/202\u{e9}",
        "\u{e9}2/29/2024",
        "12/31/2024\u{e9}",
        "1/2/0001",
        "0001/01/01",
        "01/01/0001",
        "12/31/2024   ",
        "   12/31/2024",
        "  12/31/2024  ",
        "   12/31/2024  ",
    ];
    for candidate in cases {
        assert_eq!(
            Validator::CalendarDate.validate(candidate),
            reference_calendar_date(candidate),
            "calendar parity for {candidate:?}"
        );
    }
    let alphabet = ['0', '1', '2', '9', '/', '-', ' ', '\t', '\u{e9}'];
    let mut inputs = vec![String::new()];
    for _ in 0..4 {
        let mut next = Vec::new();
        for prefix in &inputs {
            for ch in alphabet {
                let mut candidate = prefix.clone();
                candidate.push(ch);
                next.push(candidate);
            }
        }
        inputs = next;
    }
    for candidate in &inputs {
        assert_eq!(
            Validator::CalendarDate.validate(candidate),
            reference_calendar_date(candidate),
            "short calendar parity for {candidate:?}"
        );
    }
}

#[test]
fn the_suffix_sweep_agrees_with_direct_validation_on_every_suffix() {
    // The sweep is what keeps a nested capture family linear, so it has
    // to answer exactly what `validate` would for every suffix of every
    // run — not just the ones a test happens to pick.
    let runs = [
        "",
        "a",
        "1",
        "sk-sk-sk-1",
        "4111111111111111",
        "4111-1111-1111-1111",
        "37.7749, -122.4194",
        "0,0",
        "abc,def",
        "12/31/2024",
        "021000021",
        "\u{FFFD}12",
    ];
    for validator in [Validator::HasDigit, Validator::GeoCoordinates] {
        for run in runs {
            if validator == Validator::GeoCoordinates && run.contains(',') {
                // A comma-bearing capture is answered one candidate at
                // a time — the pass cannot answer its suffixes — and
                // compile refuses the unbounded nestable combination,
                // so a comma-bearing family never reaches the sweep.
                assert!(!validator.sweeps(run), "{run:?}");
                continue;
            }
            assert!(validator.sweeps(run), "{run:?}");
            let mut verdicts = vec![false; run.len()];
            fill_suffix_verdicts(validator, run.as_bytes(), &mut verdicts);
            // Suffix starts are scalar boundaries; a byte inside a
            // multi-byte scalar is not a capture start at all.
            let mut start = 0;
            while start < run.len() {
                assert_eq!(
                    verdicts[start],
                    validator.validate(&run[start..]),
                    "{validator:?} suffix {start} of {run:?}"
                );
                start += run[start..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
}

#[test]
fn the_bounded_validators_refuse_a_long_candidate_without_walking_it() {
    // Both checks are reachable as a rule's validator over an
    // unbounded tail, so each has to answer a long candidate in O(1)
    // rather than scanning it first.
    let long_digits = "0".repeat(200_000);
    assert!(!Validator::UsAbaRouting.validate(&long_digits));
    assert!(!Validator::UsAbaRouting.validate(&format!("{long_digits}1")));
    assert!(!Validator::CalendarDate.validate(&long_digits));
    let long_date = format!("12/31/202{}", "4".repeat(100_000));
    assert!(!Validator::CalendarDate.validate(&long_date));
    // The checks still pass their own shapes.
    assert!(Validator::UsAbaRouting.validate("021000021"));
    assert!(Validator::CalendarDate.validate("12/31/2024"));
}

#[test]
fn a_geo_validator_refuses_a_capture_it_cannot_sweep() {
    // The geo verdict scans a comma-separated pair, so it is not
    // composable across one capture's suffixes: a nestable capture that
    // may be both unbounded and comma-bearing is refused, and every
    // shape that stays linear is accepted.
    let comma = Charset::from_chars("0123456789,").expect("custom charset");
    let comma_prefix = |max_tail: Option<usize>| {
        let mut spec = prefix("geo", &["a-"], 1);
        spec.validator = Some(Validator::GeoCoordinates);
        if let RuleSpecKind::Prefix {
            tail_charset,
            max_tail: bound,
            ..
        } = &mut spec.kind
        {
            *tail_charset = comma.clone();
            *bound = max_tail;
        }
        spec
    };
    assert!(refuses(vec![comma_prefix(None)]).contains("set max_tail"));
    // A bounded tail is a constant per candidate.
    compile(vec![comma_prefix(Some(24))]);

    // A comma-free (named) charset is answered by one suffix pass.
    let mut named = prefix("geo", &["a-"], 1);
    named.validator = Some(Validator::GeoCoordinates);
    compile(vec![named]);

    // A context value that may be long and carry a comma is refused;
    // bounding the runs keeps it.
    let comma_value = |max: Option<usize>| {
        let mut ctx = context(
            "geo",
            &["geo"],
            vec![Seg::Run {
                charset: comma.clone(),
                min: 1,
                max,
                maximal: true,
                capture: false,
            }],
        );
        ctx.validator = Some(Validator::GeoCoordinates);
        ctx
    };
    assert!(refuses(vec![comma_value(None)]).contains("give every run a max"));
    compile(vec![comma_value(Some(24))]);
    // A marked segment does not narrow a context rule's capture: the
    // validator still sees the whole value, so bounding only that
    // segment leaves the same unbounded comma-bearing capture.
    let mut captured = comma_value(None);
    if let RuleSpecKind::Context { value_segments, .. } = &mut captured.kind {
        if let Seg::Run { capture, max, .. } = &mut value_segments[0] {
            *capture = true;
            *max = Some(24);
        }
        value_segments.push(Seg::Run {
            charset: comma.clone(),
            min: 1,
            max: None,
            maximal: true,
            capture: false,
        });
    }
    assert!(refuses(vec![captured]).contains("give every run a max"));

    // A segment rule's capture is the last capture-marked segment (or
    // the whole match), and its candidates are no longer disjoint: a
    // validator-rejected match resumes one scalar in so it cannot hide
    // an overlapping match. That makes an unbounded comma-bearing
    // capture quadratic, so it is refused exactly like the two shapes
    // above; bounding the runs keeps the shape accepted.
    let comma_segment = |max: Option<usize>| {
        let mut segment = rule(
            "geo",
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 1,
                        max,
                        maximal: true,
                        capture: false,
                    },
                    Seg::Literal {
                        value: ", ".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 1,
                        max,
                        maximal: true,
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        segment.validator = Some(Validator::GeoCoordinates);
        segment
    };
    assert!(refuses(vec![comma_segment(None)]).contains("give every run a max"));
    // The same rule with a bounded run is a constant per candidate.
    compile(vec![comma_segment(Some(24))]);
    // A capture-marked segment bounds what the validator reads: only the
    // marked run needs the bound, and an unbounded comma-free sibling is
    // still answered by one suffix pass.
    let mut marked = comma_segment(None);
    if let RuleSpecKind::Segment { segments, .. } = &mut marked.kind {
        segments[0] = Seg::Run {
            charset: Charset::Digits,
            min: 1,
            max: Some(24),
            maximal: true,
            capture: true,
        };
    }
    compile(vec![marked]);
}

#[test]
fn the_linear_order_ascending_and_stable_at_every_size_and_key_range() {
    // Every ordering the engine does goes through this one pass: a stable
    // ascending order, duplicates included, for the small inputs that take
    // the comparison path, the inputs just past it, and key ranges whose
    // wide digits are all zero (the radix passes must stop early there).
    let mut cases: Vec<Vec<usize>> = Vec::new();
    for len in [0, 1, 2, 3, 127, 128, 129, 256, 1_000] {
        cases.push((0..len).map(|index| index * 37 % 5).collect());
        cases.push((0..len).map(|index| index * 37 % 1_000).collect());
        cases.push((0..len).map(|index| index * 1_000_003).collect());
        cases.push((0..len).map(|index| usize::MAX - index).collect());
        cases.push(vec![7usize; len]);
    }
    for keys in cases {
        let order = order_by_key(&keys);
        let mut want: Vec<usize> = (0..keys.len()).collect();
        want.sort_by_key(|&index| keys[index]);
        assert_eq!(
            order,
            want,
            "keys of length {} in {:?}",
            keys.len(),
            &keys[..keys.len().min(8)]
        );
    }
    assert_eq!(order_by_key(&[]), Vec::<usize>::new());
    assert_eq!(order_by_key(&[5]), vec![0]);
}

#[test]
fn the_linear_order_skips_comparison_and_radix_work_it_cannot_need() {
    fn radix_passes(keys: &[usize]) -> usize {
        ORDER_RADIX_PASSES.with(|passes| {
            passes.set(0);
            let order = order_by_key(keys);
            let mut want: Vec<usize> = (0..keys.len()).collect();
            want.sort_by_key(|&index| keys[index]);
            assert_eq!(order, want);
            passes.get()
        })
    }

    assert_eq!(radix_passes(&vec![usize::MAX; ORDER_SORT_MAX_KEYS]), 0);
    assert_eq!(radix_passes(&vec![0; ORDER_SORT_MAX_KEYS + 1]), 0);
    assert_eq!(radix_passes(&vec![1; ORDER_SORT_MAX_KEYS + 1]), 1);
    let mut two_digits = vec![1; ORDER_SORT_MAX_KEYS + 1];
    two_digits[0] = 1 << ORDER_RADIX_BITS;
    assert_eq!(radix_passes(&two_digits), 2);
}

#[test]
fn staged_reporting_maps_spans_back_through_drops_and_growth() {
    // `OriginMap::splice` now walks its pieces with a forward cursor,
    // so a zero-length replacement (a drop) and a growing replacement
    // are the two shapes that have to keep the mapping exact.
    let mut dropped = prefix("marker", &["REDACT"], 1);
    dropped.replace = Some(Replace::Drop);
    dropped.kind = literal_segments(&["REDACT"]);
    let late = rule(
        "tail",
        RuleSpecKind::Segment {
            segments: vec![Seg::Literal {
                value: "zz".to_owned(),
                case_insensitive: false,
                capture: false,
            }],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    let mut late = late;
    late.stage = 1;
    let redactor = compile(vec![dropped, late]);
    let text = "x REDACT y zz";
    assert_eq!(scrub(&redactor, text), "x  y ***");
    let (_, spans) = redactor.raw_pipeline::<true>(text).expect("scan runs");
    // The stage-1 span is reported in INPUT coordinates (after the
    // stage-0 drop shifted it left).
    assert_eq!(
        spans
            .iter()
            .map(|span| (span.start, span.end, span.rule))
            .collect::<Vec<_>>(),
        vec![(2, 8, 0), (11, 13, 1)]
    );
}

#[test]
fn the_cursor_splice_matches_a_per_position_reference() {
    // `OriginMap::splice` replaced a per-position binary search with a
    // forward cursor. This walks several splices (a drop, growth,
    // shrinkage, and a no-op) and compares every position the cursor
    // version can answer with the reference mapping it replaced.
    fn reference(pieces: &[Piece], len: usize, pos: usize) -> usize {
        if pos >= len {
            return pieces.last().map_or(pos, |piece| piece.orig_end);
        }
        let index = pieces.partition_point(|piece| piece.cur_end <= pos);
        let piece = &pieces[index];
        if piece.verbatim {
            piece.orig_start + (pos - piece.cur_start)
        } else {
            // This reference answers map_pos: a start anywhere in a
            // replacement belongs to that replacement's source start.
            // map_end_pos deliberately differs inside the piece.
            piece.orig_start
        }
    }
    fn check(map: &OriginMap, len: usize) {
        // The pieces tile the current text exactly.
        let mut at = 0usize;
        for piece in &map.pieces {
            assert_eq!(piece.cur_start, at);
            assert!(piece.cur_end >= piece.cur_start);
            at = piece.cur_end;
        }
        assert_eq!(at, len);
        assert_eq!(map.len, len);
        let mut cursor = 0usize;
        for pos in 0..=len {
            assert_eq!(
                map.map_pos(&mut cursor, pos),
                reference(&map.pieces, len, pos),
                "pos {pos}"
            );
        }
    }
    let text = "abcdefghijklmnopqrstuvwxyz0123456789";
    let map = OriginMap::identity(text.len());
    check(&map, text.len());

    // [2, 5) drops (zero-length replacement), [10, 12) grows to 9.
    let spans = vec![
        Resolved {
            start: 2,
            end: 5,
            winner: Candidate {
                start: 2,
                end: 5,
                cap: None,
                rule: 0,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
        Resolved {
            start: 10,
            end: 12,
            winner: Candidate {
                start: 10,
                end: 12,
                cap: None,
                rule: 1,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
    ];
    let (mapped, next) = map.splice(&spans, &[0, 9]);
    assert_eq!(
        mapped
            .iter()
            .map(|span| (span.start, span.end))
            .collect::<Vec<_>>(),
        vec![(2, 5), (10, 12)]
    );
    check(&next, map.len - 3 - 2 + 9);
    // [0, 1) shrinks to 1 byte (unchanged length), [4, 6) drops.
    let spans = vec![
        Resolved {
            start: 0,
            end: 1,
            winner: Candidate {
                start: 0,
                end: 1,
                cap: None,
                rule: 0,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
        Resolved {
            start: 4,
            end: 6,
            winner: Candidate {
                start: 4,
                end: 6,
                cap: None,
                rule: 0,
                strict_auth: false,
                auth_companion: false,
                api_key_owner: false,
                api_key_query_fallback: false,
                anchor_aware: false,
                quoted_container: false,
                lane: Lane::Raw,
                synthetic_obligation: false,
            },
            capture_covers_cluster: true,
        },
    ];
    let len = next.len;
    let (mapped, after) = next.splice(&spans, &[1, 0]);
    assert_eq!(mapped[0].start, 0);
    assert_eq!(mapped[1].start, reference(&next.pieces, len, 4));
    check(&after, len - 2);
}

#[test]
fn a_nested_validator_family_reports_every_surviving_start() {
    // Every `sk-` in the run shares the tail, so the family is the
    // sweep's shape: the leftmost candidate is the winner and the union
    // starts at the first marker, even when only an inner tail has the
    // digit the validator asks for.
    let mut spec = prefix("sk", &["sk-"], 1);
    spec.validator = Some(Validator::HasDigit);
    let redactor = compile(vec![spec]);
    assert_eq!(scrub(&redactor, "sk-sk-sk-1"), "***");
    // Without a digit anywhere, no candidate survives.
    assert_eq!(scrub(&redactor, "sk-sk-sk-"), "sk-sk-sk-");
    // A valid inner tail is enough: the union still starts leftmost.
    assert_eq!(scrub(&redactor, "sk-sk-9"), "***");
}

#[cfg(feature = "fold")]
pub(super) fn builtin_spec(name: &str, spec: &str) -> RuleSpec {
    rule(
        name,
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse(spec).expect("known builtin"),
        },
    )
}

#[test]
#[cfg(feature = "fold")]
fn compiled_redactor_preserves_nested_legacy_auth_anchors_raw_and_folded() {
    for preset in ["log:default", "log:all", "log:auth_headers"] {
        let redactor = compile(vec![builtin_spec("auth", preset)]);
        for (text, legacy_want) in [
            (
                "Authorization: Bearer X-Authorization: Basic secret123",
                "Authorization: Bearer X-Authorization: Basic ***",
            ),
            (
                "Authorization: Bearer Author\u{0130}zation: Basic secret123",
                "Authorization: Bearer Author\u{0130}zation: Basic ***",
            ),
        ] {
            let want = if preset == "log:all" {
                "Authorization: Bearer ***"
            } else {
                legacy_want
            };
            assert_eq!(scrub(&redactor, text), want, "{preset} raw: {text:?}");
            let folded = redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, true, None)
                .expect("folded scan runs");
            assert_eq!(folded, want, "{preset} folded: {text:?}");
            assert!(!folded.contains("secret123"));
        }
        let text = "Authorization: Bearer Authorization: Basic secret123";
        let want = "Authorization: Bearer Authorization: Basic ***";
        assert_eq!(scrub(&redactor, text), want, "{preset} raw canonical");
        let folded = redactor
            .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, true, None)
            .expect("folded scan runs");
        assert_eq!(folded, want, "{preset} folded canonical");
        assert!(!folded.contains("secret123"));
        // Deleted-separator folded cases keep the legacy header and mask its secret,
        // matching the raw scan's treatment of the outer `Bearer\n` line.
        let nl_x = "Authorization: Bearer\nX-Authorization: Basic secret123";
        let want_nl_x = if preset == "log:all" {
            "Authorization: ***\nX-Authorization: Basic ***"
        } else {
            "Authorization: Bearer\nX-Authorization: Basic ***"
        };
        assert_eq!(scrub(&redactor, nl_x), want_nl_x, "{preset} raw nl_x");
        let out_x = redactor
            .scrub_folded(nl_x, fold_impl::Mode::AsciiPrintable, false, None)
            .expect("folded scan runs");
        assert_eq!(
            out_x, want_nl_x,
            "{preset} ascii_printable deleted newline before X-Authorization"
        );
        let nl_uni = "Authorization: Bearer\nAuthor\u{0130}zation: Basic secret123";
        let want_nl_uni = if preset == "log:all" {
            "Authorization: ***\nAuthor\u{0130}zation: Basic ***"
        } else {
            "Authorization: Bearer\nAuthor\u{0130}zation: Basic ***"
        };
        assert_eq!(scrub(&redactor, nl_uni), want_nl_uni, "{preset} raw nl_uni");
        let out_uni = redactor
            .scrub_folded(
                nl_uni,
                fold_impl::Mode::Strip(fold_impl::StripMode::Renderless),
                false,
                None,
            )
            .expect("folded scan runs");
        assert_eq!(
            out_uni, want_nl_uni,
            "{preset} renderless deleted newline before Unicode Authorization"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn compiled_unknown_scheme_headers_restore_folded_newline_boundaries() {
    for preset in ["log:default", "log:all", "log:auth_headers"] {
        let redactor = compile(vec![builtin_spec("auth", preset)]);
        let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
        for (text, want) in [
            (
                "Authorization: Bearer abc\nX-Authorization: SSWS tok123",
                "Authorization: Bearer ***\nX-Authorization: SSWS ***",
            ),
            (
                "Authorization: Bearer abc\nX-Authorization: CustomSchemeSignature token=secret",
                "Authorization: Bearer ***\nX-Authorization: ***",
            ),
        ] {
            assert_eq!(scrub(&redactor, text), want, "{preset} raw");
            let folded = redactor
                .scrub_folded(text, mode, false, None)
                .expect("folded scan runs");
            assert_eq!(folded, want, "{preset} folded");
            assert!(!folded.contains("tok123"), "{preset}");
            assert!(!folded.contains("CustomSchemeSignature"), "{preset}");
            assert!(!folded.contains("token=secret"), "{preset}");
            assert_eq!(
                redactor
                    .scrub_folded(&folded, mode, false, None)
                    .expect("fixed-point folded scan runs"),
                folded,
                "{preset} folded fixed point"
            );
        }
        let nested = "Authorization: Bearer X-Authorization: CustomSchemeSignature token=secret";
        let nested_want = if preset == "log:all" {
            "Authorization: Bearer ***"
        } else {
            "Authorization: Bearer X-Authorization: ***"
        };
        assert_eq!(scrub(&redactor, nested), nested_want, "{preset} nested raw");
        let nested_folded = redactor
            .scrub_folded(nested, mode, false, None)
            .expect("nested folded scan runs");
        assert_eq!(nested_folded, nested_want, "{preset} nested folded");
        assert_eq!(
            redactor
                .scrub_folded(&nested_folded, mode, false, None)
                .expect("nested fixed-point scan runs"),
            nested_folded,
            "{preset} nested folded fixed point"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_legacy_anchor_reconciliation_survives_api_key_companion() {
    let redactor = compile(vec![
        builtin_spec("auth", "log:auth_headers"),
        builtin_spec("keys", "log:api_key_headers"),
    ]);
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let text = "Authorization: Bearer X-Authori\u{200b}zation: Basic secret123\n\
                x-api-key: X-Authori\u{200b}zation: Basic secret456";
    let want = "Authorization: Bearer X-Authori\u{200b}zation: Basic ***\n\
                x-api-key: ***";
    let out = redactor
        .scrub_folded(text, mode, true, None)
        .expect("folded scan runs");
    assert_eq!(out, want);
    assert!(!out.contains("secret123"));
    assert!(!out.contains("secret456"));
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, true, None)
            .expect("fixed-point scan runs"),
        want
    );
    let spans = redactor
        .find_spans_folded(text, mode, true, None, false)
        .expect("folded spans run");
    let mut rules: Vec<&str> = spans.iter().map(|span| span.rule.as_str()).collect();
    rules.sort_unstable();
    rules.dedup();
    assert_eq!(rules, vec!["auth", "keys"]);
}

#[test]
#[cfg(feature = "fold")]
fn folded_cross_rule_non_auth_anchors_survive_reconciliation() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    type BuiltinStage = (&'static str, &'static str, u8);
    let cases: &[(Vec<BuiltinStage>, &str, &str)] = &[
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 0),
            ],
            "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
        (
            vec![("all", "log:all", 0)],
            "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("oauth", "log:oauth_tokens", 0),
            ],
            "Cookie: a=1 access_\u{200b}token: secret123",
            "Cookie: *** access_\u{200b}token: ***",
        ),
        (
            vec![("all", "log:all", 0)],
            "Cookie: a=1 access_\u{200b}token: secret123",
            "Cookie: *** access_\u{200b}token: ***",
        ),
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
        (
            vec![
                ("cookie", "log:cookie_headers", 0),
                ("keys", "log:api_key_headers", 1),
            ],
            "Cookie: a=1 Coo\u{200b}kie: sid=secret",
            "Cookie: ***",
        ),
        (
            vec![("all", "log:all", 0)],
            "Cookie: a=1 Coo\u{200b}kie: sid=secret1 x-api-\u{200b}key: secret2",
            "Cookie: *** x-api-\u{200b}key: ***",
        ),
    ];
    for (specs, text, want) in cases {
        let rules = specs
            .iter()
            .map(|&(name, spec, stage)| {
                let mut spec = builtin_spec(name, spec);
                spec.stage = stage;
                spec
            })
            .collect();
        let redactor = compile(rules);
        let out = redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scrub runs");
        assert_eq!(out, *want, "{specs:?}");
        assert_eq!(
            redactor
                .scrub_folded(&out, mode, true, None)
                .expect("fixed-point scrub runs"),
            *want,
            "{specs:?} fixed point"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn folded_anchor_coverage_uses_only_anchor_aware_candidates() {
    let redactor = compile(vec![
        builtin_spec("first", "log:jwt_tokens"),
        builtin_spec("second", "log:jwt_tokens"),
        builtin_spec("auth", "log:auth_headers_strict"),
    ]);
    let candidate = |start, end, rule, anchor_aware, lane| Candidate {
        start,
        end,
        cap: None,
        rule,
        strict_auth: false,
        auth_companion: false,
        api_key_owner: false,
        api_key_query_fallback: false,
        anchor_aware,
        quoted_container: false,
        lane,
        synthetic_obligation: false,
    };
    let mut candidates = vec![
        candidate(20, 100, 0, false, Lane::Raw),
        candidate(0, 100, 1, false, Lane::Raw),
        candidate(20, 30, 2, true, Lane::Folded),
    ];
    let cache = FoldedCache {
        anchors: Some(PreparedFoldedAnchors::Shared(vec![AnchorFrame {
            start: 10,
            end: 20,
            families: ANCHOR_FAMILY_AUTH_STRICT,
        }])),
        ..FoldedCache::default()
    };

    redactor.reconcile_folded_anchors(&mut candidates, &cache);

    // The non-aware (20, 100) candidate must not prove coverage for the
    // crossing candidate. The only aware candidate ends at 30, so the
    // crossing candidate must retain its fail-closed (0, 100) geometry.
    assert_eq!((candidates[1].start, candidates[1].end), (0, 100));
}

#[test]
#[cfg(feature = "fold")]
fn folded_later_anchor_owner_allowlist_does_not_uncover_value() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let mut owner = builtin_spec("keys", "log:api_key_headers");
    owner.stage = 1;
    owner.allow_exact = vec!["sk-SECRET123".to_owned()];
    let redactor = compile(vec![builtin_spec("cookie", "log:cookie_headers"), owner]);
    let text = "Cookie: a=1 x-api-\u{200b}key: sk-SECRET123";
    let raw = redactor.scrub(text).expect("raw scrub runs");
    assert_eq!(raw, "Cookie: ***");

    let out = redactor
        .scrub_folded(text, mode, true, None)
        .expect("folded scrub runs");

    assert_eq!(out, raw);
    assert!(!out.contains("sk-SECRET123"));
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, true, None)
            .expect("fixed-point scrub runs"),
        raw
    );
}

#[test]
#[cfg(feature = "fold")]
fn folded_wrapper_quoted_containers_match_raw_scrub_and_spans() {
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let redactor = compile(vec![builtin_rule("all", "log:all")]);
    let double_escaped = format!(
        "'{{\"hdr\": \"Cookie: {}\"a=1 x-api-\\u200bkey: sk-SECRET123{}\"\"}}'",
        "\\".repeat(4),
        "\\".repeat(4),
    );
    let cases = [
        "{\"hdr\": \"Cookie: a=1 x-api-\u{200b}key: sk-SECRET123\"}",
        "{\"hdr\": \"Cookie: \\\"a=1 x-api-\u{200b}key: sk-SECRET123\\\"\"}",
        double_escaped.as_str(),
        "{\"hdr\": \"Authorization: \\\"Bearer secr\u{200b}et123\\\"\"}",
        "{\"hdr\": \"Cookie: \\\"sid=secr\u{200b}et123\\\"\"}",
    ];
    for text in cases {
        let raw = redactor.scrub(text).expect("raw scrub runs");
        let folded = redactor
            .scrub_folded(text, mode, true, None)
            .expect("folded scrub runs");
        assert_eq!(folded, raw, "{text}");
        assert_eq!(
            redactor
                .scrub_folded(&folded, mode, true, None)
                .expect("fixed-point scrub runs"),
            raw,
            "{text} fixed point"
        );
        assert_eq!(
            redactor
                .find_spans_folded(text, mode, true, None, true)
                .expect("folded spans run"),
            redactor.find_spans(text, true).expect("raw spans run"),
            "{text} resolved spans"
        );
        assert_eq!(
            redactor
                .find_spans_folded(text, mode, true, None, false)
                .expect("folded unresolved spans run"),
            redactor
                .find_spans(text, false)
                .expect("raw unresolved spans run"),
            "{text} unresolved spans"
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn matched_labels_folded_applies_strict_subsumption_across_raw_and_folded_lanes() {
    let redactor = compile(vec![
        builtin_spec("strict", "log:auth_headers_strict"),
        builtin_spec("companion", "log:auth_headers"),
    ]);
    // Long token ensures the raw `auth_headers` bare-scheme arm matches
    // `Bearer abcdef1234567890` in the raw lane while `auth_headers_strict`
    // only matches in the folded lane once `\u{200b}` is dropped.
    let text = "Authori\u{200b}zation: Bearer abcdef1234567890";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let out = redactor
        .scrub_folded(text, mode, true, None)
        .expect("folded scrub runs");
    assert_eq!(out, "Authori\u{200b}zation: Bearer ***");
    let spans = redactor
        .find_spans_folded(text, mode, true, None, false)
        .expect("folded spans run");
    let span_labels: Vec<&str> = spans.iter().map(|s| s.label.as_str()).collect();
    assert_eq!(span_labels, vec!["strict"]);
    assert_eq!(
        redactor
            .matched_labels_folded(text, mode, true, None)
            .expect("folded labels run"),
        span_labels
    );
    assert!(
        redactor
            .contains_folded(text, mode, true, None)
            .expect("folded contains runs")
    );
}

#[test]
#[cfg(feature = "fold")]
fn detection_fold_skips_offset_tables_for_non_projecting_builtins() {
    let text = "hello\u{200b}world";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    for spec in ["secret:all", "pii:default", "log:jwt_tokens"] {
        let redactor = compile(vec![builtin_spec("r", spec)]);
        let fold = redactor
            .detection_fold(text, mode, true, None, &[])
            .expect("detection fold runs")
            .expect("mutated fold");
        assert!(
            fold.origins.is_none(),
            "{spec} should not allocate an offset table in detection_fold"
        );
    }
    for spec in [
        "log:bare_bearer",
        "log:auth_headers_extended",
        "log:auth_headers_strict",
        "log:all",
    ] {
        let redactor = compile(vec![builtin_spec("r", spec)]);
        let fold = redactor
            .detection_fold(text, mode, true, None, &[])
            .expect("detection fold runs")
            .expect("mutated fold");
        assert!(
            fold.origins.is_some(),
            "{spec} requires an offset table in detection_fold"
        );
    }
    let mut allowlisted = builtin_spec("jwt", "log:jwt_tokens");
    allowlisted.allow_exact = vec!["dummy".to_owned()];
    let redactor = compile(vec![allowlisted]);
    let fold = redactor
        .detection_fold(text, mode, true, None, &[])
        .expect("detection fold runs")
        .expect("mutated fold");
    assert!(
        fold.origins.is_some(),
        "allowlisted builtin requires an offset table in detection_fold"
    );
}

#[test]
#[cfg(feature = "fold")]
fn map_sorted_folded_spans_matches_folded_mapper_byte_for_byte() {
    let cases: &[(&str, fold_impl::Mode, bool)] = &[
        // Deletions at start, middle, and EOF.
        (
            "\u{200b}ab\u{200b}\u{200b}cd\u{200b}",
            fold_impl::Mode::NfkcDefaultIgnorable,
            true,
        ),
        // NFKC 1-to-many expansions (repeated origins) mixed with deletions.
        (
            "ﬁ\u{200b}ﬀ™x-api-key:①②",
            fold_impl::Mode::NfkcDefaultIgnorable,
            true,
        ),
        // Astral 4-byte UTF-8 scalars with deletions and ascii_printable drops.
        ("🔐ab🔐🔐cd🔐", fold_impl::Mode::AsciiPrintable, false),
        // Mixed NFKC ligature + astral + trailing deletion at EOF.
        (
            "😀ﬃ\u{200c}Cookie: sid=1\u{200b}",
            fold_impl::Mode::NfkcInvisible,
            true,
        ),
    ];
    for &(original, mode, fullstop) in cases {
        let folded = fold_impl::fold_with_offsets_masked(original, mode, fullstop, None, true, &[])
            .expect("fold succeeds");
        let folded_text = folded.text.as_ref();
        let origins = folded.origins.as_deref().expect("origins requested");
        let mapper = FoldedMapper::new(original, folded_text, origins);
        let boundaries: Vec<usize> = folded_text
            .char_indices()
            .map(|(b, _)| b)
            .chain(std::iter::once(folded_text.len()))
            .collect();
        // Test adjacent single-char spans (including across NFKC repeats
        // and deletion gaps), multi-char spans, and EOF-touching spans.
        let adjacent: Vec<(usize, usize)> = boundaries.windows(2).map(|w| (w[0], w[1])).collect();
        let mut got = adjacent.clone();
        map_sorted_folded_spans(original, folded_text, origins, &mut got);
        let expected: Vec<(usize, usize)> = adjacent
            .iter()
            .map(|&(s, e)| mapper.map_span(s, e))
            .collect();
        assert_eq!(got, expected, "adjacent spans mismatch for {original:?}");

        // Also test non-adjacent spans including zero-width at start and EOF.
        let mut mixed = vec![
            (0, 0),
            (0, folded_text.len()),
            (folded_text.len(), folded_text.len()),
        ];
        let expected_mixed: Vec<(usize, usize)> =
            mixed.iter().map(|&(s, e)| mapper.map_span(s, e)).collect();
        // `map_sorted_folded_spans` accepts sorted start- and
        // end-monotonic spans, including touching or overlapping ones;
        // test each individually, pairwise non-overlapping, and overlapping.
        for (span, want) in mixed.drain(..).zip(expected_mixed) {
            let mut single = vec![span];
            map_sorted_folded_spans(original, folded_text, origins, &mut single);
            assert_eq!(single[0], want, "single span {span:?} for {original:?}");
        }
        if boundaries.len() >= 4 {
            let pairs = vec![
                (boundaries[0], boundaries[1]),
                (boundaries[2], boundaries[boundaries.len() - 1]),
            ];
            let expected_pairs: Vec<(usize, usize)> =
                pairs.iter().map(|&(s, e)| mapper.map_span(s, e)).collect();
            let mut got_pairs = pairs;
            map_sorted_folded_spans(original, folded_text, origins, &mut got_pairs);
            assert_eq!(got_pairs, expected_pairs, "pair spans for {original:?}");
            let overlapping = vec![
                (boundaries[0], boundaries[2]),
                (boundaries[1], boundaries[3]),
            ];
            let expected_overlapping: Vec<(usize, usize)> = overlapping
                .iter()
                .map(|&(s, e)| mapper.map_span(s, e))
                .collect();
            let mut got_overlapping = overlapping;
            map_sorted_folded_spans(original, folded_text, origins, &mut got_overlapping);
            assert_eq!(
                got_overlapping, expected_overlapping,
                "overlapping spans for {original:?}"
            );
        }
    }
}

#[test]
#[cfg(feature = "fold")]
fn renderless_fold_restores_deleted_newline_before_legacy_auth_headers() {
    let mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
    let default_redactor = compile(vec![builtin_spec("auth", "log:default")]);
    for (text, want) in [
        (
            "Authorization: Bearer abc\nAuthorization: Basic secret123",
            "Authorization: Bearer ***\nAuthorization: Basic ***",
        ),
        (
            "Authorization: Bearer abc\nAuthorization=Basic secret123",
            "Authorization: Bearer ***\nAuthorization=Basic ***",
        ),
        (
            "Authorization: Bearer abc\nproxy_authorization: Basic secret123",
            "Authorization: Bearer ***\nproxy_authorization: Basic ***",
        ),
    ] {
        let out = default_redactor
            .scrub_folded(text, mode, false, None)
            .expect("renderless scrub runs");
        assert_eq!(out, want, "{text:?}");
        assert!(!out.contains("secret123"), "{out:?}");
        assert_eq!(
            default_redactor
                .scrub_folded(&out, mode, false, None)
                .expect("fixed point runs"),
            out
        );
    }

    let all_redactor = compile(vec![builtin_spec("auth", "log:all")]);
    let unicode_text = "Authorization: Bearer abc\nAuthor\u{0131}zation: Basic secret123";
    let unicode_want = "Authorization: Bearer ***\nAuthor\u{0131}zation: Basic ***";
    let out = all_redactor
        .scrub_folded(unicode_text, mode, false, None)
        .expect("renderless unicode scrub runs");
    assert_eq!(out, unicode_want);
    assert!(!out.contains("secret123"));
    assert_eq!(
        all_redactor
            .scrub_folded(&out, mode, false, None)
            .expect("fixed point runs"),
        out
    );
}

#[test]
#[cfg(feature = "fold")]
fn folded_scans_preserve_long_hyphen_prefixed_legacy_auth_anchors() {
    for preset in ["log:default", "log:all"] {
        let redactor = compile(vec![builtin_spec("auth", preset)]);
        for (text, legacy_want) in [
            (
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic secret123",
                "Authorization: Bearer X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic ***",
            ),
            (
                "Authorization: Bearer tok|X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic secret123",
                "Authorization: Bearer ***|X-Very-Long-Custom-Prefix-Authori\u{200b}zation: Basic ***",
            ),
        ] {
            let want = if preset == "log:all" {
                "Authorization: Bearer ***"
            } else {
                legacy_want
            };
            let out = redactor
                .scrub_folded(text, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                .expect("folded scrub runs");
            assert_eq!(out, want, "{preset} on {text:?}");
            assert!(!out.contains("secret123"));
            assert_eq!(
                redactor
                    .scrub_folded(&out, fold_impl::Mode::NfkcDefaultIgnorable, false, None)
                    .expect("fixed point runs"),
                out
            );
        }

        let nl_text =
            "Authorization: Bearer abc\nX-Very-Long-Custom-Prefix-Authorization: Basic secret123";
        let nl_want =
            "Authorization: Bearer ***\nX-Very-Long-Custom-Prefix-Authorization: Basic ***";
        let renderless = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);
        let out = redactor
            .scrub_folded(nl_text, renderless, false, None)
            .expect("renderless long hyphen scrub runs");
        assert_eq!(out, nl_want, "{preset} renderless");
        assert!(!out.contains("secret123"));
        assert_eq!(
            redactor
                .scrub_folded(&out, renderless, false, None)
                .expect("fixed point runs"),
            out
        );
    }
}

#[test]
#[cfg(feature = "fold")]
fn staged_folded_splice_resets_cache_and_projects_later_stage_spans() {
    let mut stage0 = builtin_spec("auth", "log:auth_headers");
    stage0.stage = 0;
    let mut stage1 = builtin_spec("cookie", "log:cookie_headers");
    stage1.stage = 1;
    let redactor = compile(vec![stage0, stage1]);

    let text = "Authorization: Bearer abcdef1234567890 Co\u{200b}okie: sid=secret123";
    let mode = fold_impl::Mode::NfkcDefaultIgnorable;
    let want = "Authorization: Bearer *** Co\u{200b}okie: ***";

    let out = redactor
        .scrub_folded(text, mode, false, None)
        .expect("staged folded scrub runs");
    assert_eq!(out, want);
    assert!(!out.contains("abcdef1234567890"));
    assert!(!out.contains("secret123"));

    let spans = redactor
        .find_spans_folded(text, mode, false, None, true)
        .expect("staged folded spans run");
    assert_eq!(
        spans
            .iter()
            .map(|span| (
                span.start,
                span.end,
                span.rule.as_str(),
                span.label.as_str()
            ))
            .collect::<Vec<_>>(),
        vec![(22, 38, "auth", "auth"), (48, 61, "cookie", "cookie")]
    );
    assert_eq!(
        redactor
            .matched_labels_folded(text, mode, false, None)
            .expect("folded labels run"),
        vec!["auth", "cookie"]
    );
}
