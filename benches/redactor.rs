//! Criterion benches for `redactor_impl`: the compiled declarative redaction
//! engine (`CompiledRedactor`) and the sensitive-key matcher
//! (`CompiledKeyMatcher`).
//!
//! Two cost centres are benched, because they are paid once and per call
//! respectively:
//!
//! * `compile` — building a nine-rule spec (the consumer-shaped set below).
//!   Compilation is where every refusal lives and where each stage's automaton
//!   and run bounds are precomputed, so it is the handle's amortized part.
//! * the scans — `scrub`, `contains`, `find_spans`, and `scrub_report` over
//!   plain prose (the no-fire identity lane) and over the same prose with the
//!   spec's own markers spliced in (the fire-dense lane). The two lanes differ
//!   by construction: the identity lane must stay a borrow with no
//!   allocation, and the dense lane is the one that pays the splices,
//!   the templates, and the report marshalling.
//!
//! The spec is the TaskQ/Warden-shaped set the Python battery pins
//! (`tests/test_redactor_goldens.py`): a marker + bounded tail, a trigger + value with
//! the `has_digit` validator, a `key = value` rule, a staged built-in log
//! rule, and a path segment rule with an allowlist. It is written here against
//! the Rust `RuleSpec` API, the same shape the pyo3 layer builds from the
//! mapping schema.
//!
//! The key matcher is benched twice over the same key set: the default ASCII
//! fold and `case_fold: "unicode"`. The Unicode group scans the same 4,096
//! ASCII paths (`matching_key_ascii_4k`), so it compares cell-for-cell with the
//! ASCII group's `matching_key_4k`, and adds the non-ASCII and multi-KiB fold
//! lanes.
//!
//! Run locally with `cargo bench --no-default-features --features full --bench
//! redactor` (`--no-default-features` because `extension-module` does not link
//! libpython, which a bench binary needs; `--features full` because this bench
//! target declares it). CI only compiles this target (`cargo bench --no-run`,
//! equally with both flags).

#[expect(dead_code)] // `decomposed`/`crlf` have no redaction cell (normalize.rs
// benches them), so within THIS bench's compilation the shared module's
// builders are dead — allowed here only; the expectation is self-retiring.
// Same pattern as benches/redaction.rs and benches/search.rs.
mod common;

use common::prose;
use criterion::{BenchmarkId, Criterion, Throughput, criterion_group, criterion_main};
use std::hint::black_box;
use tors::fold_impl::Mode;
use tors::redactor_impl::{
    Anchor, Boundary, BuiltinRule, Charset, CompiledKeyMatcher, CompiledRedactor, KeyCaseFold,
    KeyMatch, KeyMatcherOptions, KeyMode, QuoteMode, RedactTarget, Replace, RuleSpec, RuleSpecKind,
    Seg, Validator,
};

fn spec(name: &str, stage: u8, kind: RuleSpecKind) -> RuleSpec {
    RuleSpec {
        name: name.to_owned(),
        label: None,
        priority: 0,
        stage,
        validator: None,
        allow_prefixes: Vec::new(),
        allow_exact: Vec::new(),
        allow_case_insensitive: false,
        replace: None,
        kind,
    }
}

fn validator(mut rule: RuleSpec, which: Validator) -> RuleSpec {
    rule.validator = Some(which);
    rule
}

/// The consumer-shaped nine-rule spec: every rule kind, two stages, an
/// allowlist, a validator, and a bounded repeat.
fn consumer_specs() -> Vec<RuleSpec> {
    vec![
        spec(
            "userinfo",
            0,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:uri_userinfo").expect("a built-in log rule"),
            },
        ),
        spec(
            "fs_path",
            1,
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
                left: Boundary::Exclude(Charset::Custom(":/0123456789".to_owned())),
                right: Boundary::None,
            },
        ),
        {
            let mut rule = spec(
                "hold_token",
                0,
                RuleSpecKind::Prefix {
                    prefixes: vec!["sk-".to_owned(), "pk-".to_owned(), "rk-".to_owned()],
                    min_tail: 7,
                    max_tail: None,
                    maximal: true,
                    tail_charset: Charset::TokenDot,
                    case_insensitive: false,
                    left: Boundary::Token,
                    right: Boundary::None,
                    escape_carveouts: false,
                },
            );
            rule.replace = Some(Replace::MaskCapture("***".to_owned()));
            rule
        },
        validator(
            spec(
                "bare_auth",
                0,
                RuleSpecKind::Context {
                    phrases: vec!["bearer".to_owned(), "basic".to_owned(), "token".to_owned()],
                    value_segments: vec![Seg::Run {
                        charset: Charset::NonWsDelim,
                        min: 16,
                        max: None,
                        maximal: true,
                        capture: false,
                    }],
                    sep_chars: " \t".to_owned(),
                    max_sep_bytes: 4,
                    case_insensitive: true,
                    left: Boundary::Word,
                    right: Boundary::Word,
                    target: RedactTarget::Value,
                },
            ),
            Validator::HasDigit,
        ),
        spec(
            "query_creds",
            0,
            RuleSpecKind::Kv {
                keys: vec!["api-key".to_owned(), "password".to_owned()],
                key_match: KeyMatch::Exact,
                separators: "._-".to_owned(),
                anchors: vec![Anchor::Query],
                allow_spaces: false,
                quote_modes: vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        ),
        validator(
            spec(
                "npi",
                0,
                RuleSpecKind::Context {
                    phrases: vec!["npi".to_owned()],
                    value_segments: vec![Seg::Run {
                        charset: Charset::Digits,
                        min: 10,
                        max: Some(10),
                        maximal: false,
                        capture: false,
                    }],
                    sep_chars: " \t:#-.".to_owned(),
                    max_sep_bytes: 8,
                    case_insensitive: true,
                    left: Boundary::Word,
                    right: Boundary::Word,
                    target: RedactTarget::Value,
                },
            ),
            Validator::UsNpiLuhn,
        ),
        spec(
            "date_of_birth",
            0,
            RuleSpecKind::Context {
                phrases: vec!["dob".to_owned(), "date of birth".to_owned()],
                value_segments: vec![Seg::Run {
                    charset: Charset::Custom("0123456789/-".to_owned()),
                    min: 8,
                    max: Some(10),
                    maximal: true,
                    capture: false,
                }],
                sep_chars: " \t:#-.".to_owned(),
                max_sep_bytes: 8,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        ),
        spec(
            "street_address",
            0,
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Run {
                        charset: Charset::Digits,
                        min: 1,
                        max: Some(6),
                        maximal: true,
                        capture: false,
                    },
                    Seg::Literal {
                        value: " ".to_owned(),
                        case_insensitive: false,
                        capture: false,
                    },
                    Seg::Repeat {
                        item: Box::new(Seg::Run {
                            charset: Charset::Custom(
                                "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz.".to_owned(),
                            ),
                            min: 1,
                            max: None,
                            maximal: true,
                            capture: false,
                        }),
                        min: 1,
                        max: 4,
                        sep: Some(" ".to_owned()),
                        capture: false,
                    },
                ],
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
            },
        ),
        {
            let mut rule = spec(
                "coordinates",
                0,
                RuleSpecKind::Segment {
                    segments: vec![
                        Seg::Run {
                            charset: Charset::Custom("-0123456789.".to_owned()),
                            min: 1,
                            max: Some(24),
                            maximal: true,
                            capture: false,
                        },
                        Seg::Literal {
                            value: ", ".to_owned(),
                            case_insensitive: false,
                            capture: false,
                        },
                        Seg::Run {
                            charset: Charset::Custom("-0123456789.".to_owned()),
                            min: 1,
                            max: Some(24),
                            maximal: true,
                            capture: false,
                        },
                    ],
                    case_insensitive: false,
                    left: Boundary::Word,
                    right: Boundary::Word,
                },
            );
            rule.validator = Some(Validator::GeoCoordinates);
            rule
        },
    ]
}

fn compile() -> CompiledRedactor {
    CompiledRedactor::compile(consumer_specs(), None, None).expect("the consumer spec compiles")
}

/// One marker-bearing unit, spliced into prose for the fire-dense lane:
/// every rule kind fires at least once per repetition.
const DENSE_UNIT: &str = concat!(
    "deploy account=sk-12345678 (see https://user:pass@host/var/app/file.py) ",
    "Bearer tok1234567890abcdef by ?api-key=kk1234 and npi: 1234567893 ",
    "DOB: 02/29/2024 at 450 Oak Ave. 37.7749, -122.4194\n\n",
);

fn dense(target_bytes: usize) -> String {
    // Half plain prose, half marker-bearing units, so the lane stays ~the
    // requested size and exercises both the no-fire and the fire-dense
    // stretches of the same scan.
    let mut out = prose(target_bytes / 2);
    let units = target_bytes / DENSE_UNIT.len().max(1) + 1;
    out.push_str(&DENSE_UNIT.repeat(units / 2 + 1));
    out
}

fn bench_compile(c: &mut Criterion) {
    let mut group = c.benchmark_group("compiled_redactor_compile");
    group.bench_function("consumer_9_rules", |bench| {
        // `RuleSpec` is the uncompiled shape (it is consumed), so the batch
        // builder hands each iteration a fresh spec: the measured work is
        // the compile, not the spec construction.
        bench.iter_batched(
            consumer_specs,
            |specs| CompiledRedactor::compile(specs, None, None).expect("compiles"),
            criterion::BatchSize::SmallInput,
        )
    });
    group.finish();
}

fn bench_scrub_lanes(c: &mut Criterion) {
    let redactor = compile();
    let prose_text = prose(1024 * 1024);
    assert!(
        redactor
            .find_spans(&prose_text, true)
            .expect("no budget")
            .is_empty(),
        "the identity benchmark must stay a no-fire lane"
    );
    let dense_text = dense(1024 * 1024);
    let dense_report = redactor.scrub_report(&dense_text).expect("no budget");
    for name in [
        "userinfo",
        "fs_path",
        "hold_token",
        "bare_auth",
        "query_creds",
        "npi",
        "date_of_birth",
        "street_address",
        "coordinates",
    ] {
        assert!(
            dense_report
                .counts
                .iter()
                .any(|(rule, count)| rule == name && *count > 0),
            "the dense benchmark must exercise its {name} rule"
        );
    }
    let mut group = c.benchmark_group("compiled_redactor_scrub");
    for (label, text) in [("prose_identity", prose_text), ("dense", dense_text)] {
        let label = format!("{label}_{}B", text.len());
        group.throughput(Throughput::Bytes(text.len() as u64));
        group.bench_with_input(BenchmarkId::new("scrub", &label), &text, |bench, text| {
            bench.iter(|| redactor.scrub(black_box(text)).expect("no budget"))
        });
        group.bench_with_input(
            BenchmarkId::new("contains", &label),
            &text,
            |bench, text| bench.iter(|| redactor.contains(black_box(text)).expect("no cap")),
        );
        group.bench_with_input(
            BenchmarkId::new("find_spans", &label),
            &text,
            |bench, text| bench.iter(|| redactor.find_spans(black_box(text), true).expect("ok")),
        );
        group.bench_with_input(
            BenchmarkId::new("scrub_report", &label),
            &text,
            |bench, text| bench.iter(|| redactor.scrub_report(black_box(text)).expect("ok")),
        );
    }
    group.finish();
}

fn diverging_folded_specs() -> Vec<RuleSpec> {
    vec![
        spec(
            "oauth",
            0,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("log:oauth_tokens").expect("a built-in log rule"),
            },
        ),
        spec(
            "password_kv",
            1,
            RuleSpecKind::Kv {
                keys: vec!["password".to_owned()],
                key_match: KeyMatch::Exact,
                separators: "._-".to_owned(),
                anchors: vec![Anchor::Header, Anchor::Conninfo],
                allow_spaces: true,
                quote_modes: vec![QuoteMode::Unquoted],
                case_insensitive: true,
                split_camel_case: false,
                separator_equivalence: false,
                case_fold: KeyCaseFold::Ascii,
                preserve_key: true,
            },
        ),
    ]
}

fn bench_scrub_folded(c: &mut Criterion) {
    let redactor = compile();
    // The fold-then-detect lane over text whose marker carries a zero-width
    // splice: the fold is not the identity, so every span goes through the
    // offset map.
    let mut text = dense(1024 * 1024);
    text.push_str("token=sk-\u{200b}abcdefgh\u{200b}ijkl\n");
    let mut group = c.benchmark_group("compiled_redactor_scrub_folded");
    group.throughput(Throughput::Bytes(text.len() as u64));
    group.bench_with_input(
        BenchmarkId::new("ascii_printable", format!("{}B", text.len())),
        &text,
        |bench, text| {
            bench.iter(|| {
                redactor
                    .scrub_folded(black_box(text), Mode::AsciiPrintable, false, None)
                    .expect("no cap")
            })
        },
    );

    // A multi-stage pipeline whose folded stage-0 edits consume stage-1
    // kv anchors throughout the corpus, forcing the diverged raw shadow and
    // its projected obligations through the full folded scan.
    let diverging =
        CompiledRedactor::compile(diverging_folded_specs(), None, None).expect("compiles");
    let unit = "access_token: tok123\npassword: pwd123\n";
    let count = (1024 * 1024 / unit.len()).max(1);
    let diverging_text = unit.repeat(count);
    let sample = diverging
        .scrub_folded(&diverging_text, Mode::NfkcRenderless, false, None)
        .expect("no cap");
    assert!(
        !sample.contains("tok123") && !sample.contains("pwd123"),
        "the diverging multi-stage benchmark must mask both staged secrets"
    );
    group.throughput(Throughput::Bytes(diverging_text.len() as u64));
    group.bench_with_input(
        BenchmarkId::new(
            "diverging_multistage_nfkc_renderless",
            format!("{}B", diverging_text.len()),
        ),
        &diverging_text,
        |bench, text| {
            bench.iter(|| {
                diverging
                    .scrub_folded(black_box(text), Mode::NfkcRenderless, false, None)
                    .expect("no cap")
            })
        },
    );
    group.finish();
}

fn bench_key_matcher(c: &mut Criterion) {
    let matcher = CompiledKeyMatcher::compile(
        key_matcher_registrations(),
        Vec::new(),
        KeyMode::Segment,
        "._-".to_owned(),
        true,
    )
    .expect("the WFA key set compiles");
    let keys = key_matcher_paths();
    let mut group = c.benchmark_group("compiled_key_matcher");
    group.throughput(Throughput::Elements(keys.len() as u64));
    group.bench_function("matching_key_4k", |bench| {
        bench.iter(|| {
            keys.iter()
                .map(|key| matcher.matching_key(black_box(key)))
                .filter(|matched| matched.is_some())
                .count()
        })
    });
    group.bench_function("is_sensitive_4k", |bench| {
        bench.iter(|| {
            keys.iter()
                .filter(|key| matcher.is_sensitive(black_box(key)))
                .count()
        })
    });
    group.finish();
}

/// The same key set with `case_fold: Unicode`: a pure-ASCII key never enters
/// the fold path, so `matching_key_ascii_4k` should track
/// `compiled_key_matcher`'s `matching_key_4k`. A non-ASCII query pays the fold,
/// and the fold stays linear in the query's byte length.
fn bench_key_matcher_unicode(c: &mut Criterion) {
    let mut options = KeyMatcherOptions::default();
    options.case_fold = KeyCaseFold::Unicode;
    let matcher =
        CompiledKeyMatcher::compile_with_options(key_matcher_registrations(), Vec::new(), options)
            .expect("the WFA key set compiles with Unicode folding");

    let mut group = c.benchmark_group("compiled_key_matcher_unicode");
    let keys = key_matcher_paths();
    group.throughput(Throughput::Elements(keys.len() as u64));
    group.bench_function("matching_key_ascii_4k", |bench| {
        bench.iter(|| {
            keys.iter()
                .map(|key| matcher.matching_key(black_box(key)))
                .filter(|matched| matched.is_some())
                .count()
        })
    });

    // Every shape of simple folding: byte-length growth (`Ⱥ`, `Ⱦ`), shrink
    // (`ſ`, `K`, `İ`, `ı`, `ẞ`, `Ω`), an unchanged multi-byte scalar (`é`),
    // a non-Latin script, and scalars that must not fold at all (`ﬁ`).
    let non_ascii: [&str; 8] = [
        "x.pa\u{17f}swd",
        "x.api_\u{212a}ey",
        "x.adm\u{130}n",
        "x.adm\u{131}n",
        "\u{23a}\u{23e}\u{1e9e}\u{fb01}",
        "secret.\u{41f}\u{410}\u{420}\u{41e}\u{41b}\u{42c}",
        "\u{39a}\u{3a9}\u{394}\u{399}\u{39a}\u{39f}\u{3a3}",
        "user.email.\u{e9}",
    ];
    group.throughput(Throughput::Elements(non_ascii.len() as u64));
    group.bench_function("matching_key_non_ascii", |bench| {
        bench.iter(|| {
            non_ascii
                .iter()
                .map(|key| matcher.matching_key(black_box(key)))
                .filter(|matched| matched.is_some())
                .count()
        })
    });

    // A multi-KiB non-ASCII haystack: `Ⱥ` is two raw UTF-8 bytes and three
    // folded ones, so the fold buffer outgrows the input while the match sits
    // at the very end. Linear scaling is what keeps a long metadata key from
    // turning the fold path quadratic.
    for kib in [1usize, 4, 16] {
        let text = format!("{}x.pa\u{17f}swd", "\u{23a}".repeat(kib * 512));
        group.throughput(Throughput::Bytes(text.len() as u64));
        group.bench_with_input(
            BenchmarkId::new("matching_key_non_ascii_kib", text.len() / 1024),
            &text,
            |bench, text| bench.iter(|| matcher.matching_key(black_box(text))),
        );
    }
    group.finish();
}

/// The WFA key set every key-matcher bench registers.
fn key_matcher_registrations() -> Vec<String> {
    [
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
    ]
    .into_iter()
    .map(str::to_owned)
    .collect()
}

/// 4,096 metadata key paths: three firing and one clear shape per four.
fn key_matcher_paths() -> Vec<String> {
    (0..4096)
        .map(|i| match i % 4 {
            0 => format!("http.request.header.authorization.{i}"),
            1 => format!("gen_ai.session.id.{i}"),
            2 => format!("user.email.{i}"),
            _ => format!("tokenizer.version.{i}"),
        })
        .collect()
}

criterion_group!(
    benches,
    bench_compile,
    bench_scrub_lanes,
    bench_scrub_folded,
    bench_key_matcher,
    bench_key_matcher_unicode
);
criterion_main!(benches);
