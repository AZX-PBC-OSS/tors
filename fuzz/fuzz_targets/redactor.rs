//! `CompiledRedactor` never panics, and every compiled spec satisfies the
//! engine's public output contract on arbitrary text.
//!
//! The spec is generated from the fuzzer's bytes into the real `RuleSpec`
//! vocabulary (every rule kind including `url` with its scheme and host lists,
//! the validator set, the replacement modes, both boundary shapes, the
//! key/quotation modes), so the compiler's validation surface is exercised too:
//! a refusal must be a `RedactorError` carrying a message, never a panic.
//!
//! For every spec that compiles, on each text:
//!
//! * `find_spans` reports **in-bounds, codepoint-aligned, start-ordered,
//!   non-empty** spans of the input. Spans are non-overlapping within one
//!   stage; cross-stage reports can share input coordinates when a later rule
//!   matches an earlier replacement. The codepoint assertion is
//!   the one that matters: the spans are codepoint indices, so each is
//!   converted through the text's char offsets and sliced — a wrong unit or an
//!   off-by-one panics on a multi-byte boundary here rather than silently
//!   corrupting a consumer's splice downstream.
//! * `scrub` respects the **single-splice** contract: for a one-rule `Drop`
//!   spec the output is exactly the input with the reported spans deleted, and
//!   the identity contract holds throughout — `Cow::Borrowed` exactly when the
//!   output equals the input.
//! * `contains` is the fire predicate (`!spans.is_empty()`), `scrub_report`'s
//!   text is `scrub`'s text with the same spans and per-rule counts, and
//!   `len()` is the compiled rule count.
//! * `contains_folded` is `scrub_folded`'s fire predicate: answering `false`
//!   means `scrub_folded` returned the input unchanged, and for a one-rule
//!   whole-span `Drop` spec the answer is exactly "the fold threw the text
//!   away". Both run over every listed fold mode.
//! * `find_spans_folded` reports the same scan in codepoint input coordinates:
//!   in-bounds, non-empty and start-ordered; a report is non-empty exactly when
//!   `contains_folded` fires, for both the resolved and the unresolved mode;
//!   and on a one-rule whole-span `Drop` spec deleting the reported spans
//!   rebuilds `scrub_folded`'s output.
//! * `CompiledKeyMatcher` is driven from fuzzed option combinations
//!   (`compile_with_options`: arbitrary keys/exact keys/separators/mode/
//!   `case_insensitive`, both `case_fold` alphabets, both segmentation flags,
//!   and query strings including over-128-byte and non-ASCII inputs). Every
//!   compiled matcher is panic-free, every refusal carries a message, a
//!   `case_fold: Unicode` compile without `case_insensitive` is always refused
//!   for that reason, with both segmentation flags off and the default ASCII
//!   fold the `compile` wrapper agrees with `compile_with_options`, any
//!   returned key is one of the registered spellings, every registered entry
//!   in `keys` and `exact_keys` matches itself, and every entry in `exact_keys`
//!   resolves specifically to a spelling in `exact_keys` (exact-key
//!   precedence).
//!
//! Fixed cells run during each fuzzing process: the **assembled preset pipeline**
//! (one literal rule beside all seven namespace presets in one redactor), the
//! **multi-round convergence** lane (a fuzzed budget in `1..=4`: every scan
//! either converges inside the growth ceiling or refuses `RoundLimitExceeded`,
//! with the report and span list agreeing with the scrub), the **round span
//! budget** lane (a self-idempotent match charges one span across rounds while
//! a second changing edit is refused), the **non-retriggering idempotence**
//! lane, the **api-key list boundary** lane
//! (every RFC 9110 comma-OWS element masks and the logfmt field behind the list
//! stays, both alone and in `log:all`), the **same-value overlap resolution**
//! cell (frame-preserving JSON alternatives, folded leading invisibles,
//! incompatible bridge poisoning, capture coverage, and inner-substring
//! containment), the **strict auth list boundary** lane
//! (unknown-scheme credential shapes mask, the logfmt field behind a credential
//! stays, a prefix-exempt list splits while `allow_exact`, `#auth-param` lists,
//! and quoted values stay atomic), the checked `max_spans` budget (the
//! exact count succeeds, one below it errors; never a silent truncation), the
//! key-matcher agreement above, the **anchor-delegation** lane (the published
//! log presets and separately composed same-stage or multi-stage builtin rules
//! remove a planted credential payload while keeping the owner anchor, with
//! `scrub`, `scrub_report`, and `find_spans` agreeing and the output a one-call
//! fixed point), and the **input-cap** lane (the exact scalar
//! count accepts, one fewer refuses under both policies,
//! `LimitPolicy::Redact` answers only the bounded-work limits, and every span
//! report refuses). The structured anchor-handoff and serializer-wrapped
//! container matrix shared with the `scrub_log_text` target checks the full
//! anchor-family x owner-mask x delimiter x separator x tail space, nested
//! `Authorization` subsets, query `&` non-credential siblings, and
//! `json.dumps`/`repr()` containers with backslash runs, plus the
//! bracket-prefix x role x ampersand-count x empty-quote x seam x wrapper
//! matrix (with the documented semicolon-ampersand residual characterized
//! separately), and structured quoted/mixed strict header lists, comma-joined
//! quoted cookies, serialized multi-value header arrays across their lanes and
//! JSON/repr serializer shapes, URI-query header boundaries across the
//! api-key and auth header names, and scheme-collapsed correlation tails with
//! clean diagnostics and fail-closed guards, for secret absence, frame and
//! sibling survival, one-call fixed points, UTF-8 span boundaries, and
//! `CompiledRedactor` agreement. The **folded monotonicity** fixed cells
//! cover the five multi-stage leak mechanisms (deleted-separator overrun,
//! deletion-gap boundary erasure, fold-only earlier fire, non-separator fold
//! overlap, and replacement-created anchors across stages and rounds), and the
//! generated whole-span literal/drop oracle asserts every raw resolved source
//! interval is covered by folded resolved intervals in every fold mode. The
//! idempotence lane is deliberately scoped: a built-in rule replacing with
//! `***` and a literal placeholder that cannot contain its own marker are
//! fixed points, while an
//! arbitrary custom `Literal` replacement is not — `a -> aa` is a legal rule
//! whose output legitimately matches again (the reference Python `re.sub`
//! behaves the same way), so a global assertion would be a false invariant.

#![no_main]

#[path = "anchor_handoff.rs"]
mod anchor_handoff;

use std::borrow::Cow;
use std::collections::BTreeMap;

use arbitrary::{Arbitrary, Unstructured};
use libfuzzer_sys::fuzz_target;
use tors::redactor_impl::{
    Anchor, Boundary, BuiltinRule, Charset, CompiledKeyMatcher, CompiledRedactor,
    CompiledRedactorOptions, KeyCaseFold, KeyMatch, KeyMatcherOptions, KeyMode, LimitPolicy,
    QuoteMode, RedactTarget, RedactorError, RedactorErrorKind, Replace, RuleSpec, RuleSpecKind,
    Seg, SpanInfo, Validator,
};

// --- spec generation -------------------------------------------------------

/// A non-empty ASCII charset, the only kind `Charset::Custom` accepts.
fn ascii_set(raw: &str) -> Charset {
    let cleaned: String = raw.chars().filter(|c| c.is_ascii_graphic()).collect();
    Charset::from_chars(&cleaned).unwrap_or(Charset::TokenDot)
}

fn named_charset(raw: &str, pick: u8) -> Charset {
    if pick.is_multiple_of(3) {
        ascii_set(raw)
    } else {
        let name = Charset::NAMES[pick as usize % Charset::NAMES.len()];
        Charset::from_name(name).unwrap_or(Charset::Token)
    }
}

fn boundary(raw: &str, pick: u8) -> Boundary {
    match pick % 4 {
        0 => Boundary::None,
        1 => Boundary::Word,
        2 => Boundary::Token,
        _ => Boundary::Exclude(ascii_set(raw)),
    }
}

/// A non-empty seed string: every literal, marker, phrase, and key must be
/// non-empty, and a fuzzer's empty `String` is the common case.
fn seed<'a>(text: &'a str, fallback: &'a str) -> &'a str {
    if text.is_empty() { fallback } else { text }
}

/// One rule with the shared policy fields at their defaults; every arm in
/// `build` starts here and replaces the kind.
fn rule(name: &str, kind: RuleSpecKind) -> RuleSpec {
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

#[derive(Debug, Arbitrary)]
struct RuleCase {
    kind: u8,
    /// Seeds a literal, marker, phrase, or key.
    text: String,
    /// Seeds a custom charset / allowlist / mask.
    chars: String,
    /// The `min`-side count for tails, runs, and separator budgets.
    count: u8,
    /// The `max`-side count; `None` means unbounded.
    bound: Option<u8>,
    flag_a: bool,
    flag_b: bool,
    priority: i8,
    stage: u8,
    validator: u8,
    replace: u8,
    allow_mode: u8,
    allow_case_insensitive: bool,
}

/// The kv arm's key pair: a seeded base key, plus a longer key ending in it
/// behind a `-`, so the shared suffix lookup's longest-first resolution has a
/// suffix collision to work on. When the base key
/// seeds to its fallback it is `password`, which also matches the augmented
/// lane's fixed `password=secret123` shape. One source of truth: the
/// augmented lane below plants shapes for the longer key, and a drift
/// between the two would silently cost that coverage without failing.
fn kv_keys(case: &RuleCase) -> Vec<String> {
    let base = seed(&case.text, "password").to_owned();
    vec![
        base.clone(),
        format!("{}-{base}", seed(&case.chars, "custom")),
    ]
}

/// A usable RFC 3986 scheme from the fuzzer's seed: the allowed byte class,
/// with a leading letter when the filtered run starts with a digit, and the
/// scanner's 64-byte bound.
fn url_scheme(raw: &str) -> String {
    let mut scheme: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
        .collect();
    if !scheme
        .as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphabetic)
    {
        scheme.insert(0, 's');
    }
    scheme.truncate(tors::url_scan_impl::MAX_SCHEME_BYTES);
    scheme
}

fn build(case: &RuleCase, index: usize) -> RuleSpec {
    let name = format!("r{index}");
    let mut spec = match case.kind % 7 {
        0 => {
            let mut builtins = vec![
                "log:uri_userinfo",
                "log:uri_userinfo_full",
                "log:bare_bearer",
                "log:secret_tokens",
                "log:jwt_tokens",
                "secret:stripe_key",
                "secret:pem_key",
                "pii:contact_email",
                "pii:credit_card",
            ];
            // Every namespace preset rides alongside the individual builtins,
            // from the engine's own list so the two cannot drift.
            builtins.extend_from_slice(&BuiltinRule::PRESET_SPECS);
            let builtin = builtins[case.count as usize % builtins.len()];
            rule(
                &name,
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(builtin).expect("a known built-in rule"),
                },
            )
        }
        1 => rule(
            &name,
            RuleSpecKind::Prefix {
                prefixes: vec![
                    seed(&case.text, "sk-").to_owned(),
                    format!("{}x", seed(&case.chars, "pk-")),
                ],
                min_tail: 1 + usize::from(case.count % 8),
                max_tail: case.bound.map(|b| 1 + usize::from(b % 8)),
                maximal: case.flag_a,
                tail_charset: named_charset(&case.chars, case.count),
                case_insensitive: case.flag_b,
                left: boundary(&case.chars, case.kind),
                right: boundary(&case.chars, case.count),
                escape_carveouts: case.flag_a && case.flag_b,
            },
        ),
        2 => rule(
            &name,
            RuleSpecKind::Segment {
                segments: vec![
                    Seg::Literal {
                        value: seed(&case.text, "abc").to_owned(),
                        case_insensitive: case.flag_a,
                        capture: false,
                    },
                    Seg::Run {
                        charset: named_charset(&case.chars, case.count),
                        min: 1 + usize::from(case.count % 4),
                        max: case.bound.map(|b| 1 + usize::from(b % 4)),
                        maximal: case.flag_a,
                        capture: case.flag_b,
                    },
                ],
                case_insensitive: case.flag_b,
                left: boundary(&case.chars, case.kind),
                right: boundary(&case.chars, case.count),
            },
        ),
        3 => rule(
            &name,
            RuleSpecKind::Context {
                phrases: vec![
                    seed(&case.text, "dob").to_owned(),
                    format!("{} tag", seed(&case.chars, "npi")),
                ],
                value_segments: vec![Seg::Run {
                    charset: named_charset(&case.chars, case.count),
                    min: 1 + usize::from(case.count % 6),
                    max: case.bound.map(|b| 1 + usize::from(b % 6)),
                    maximal: case.flag_a,
                    capture: false,
                }],
                // The field refuses a newline or carriage return by design, so the
                // separator alphabet is fixed and safe.
                sep_chars: " \t:#-.".to_owned(),
                max_sep_bytes: 1 + usize::from(case.count % 32),
                case_insensitive: case.flag_b,
                left: boundary(&case.chars, case.kind),
                right: boundary(&case.chars, case.count),
                target: if case.flag_a {
                    RedactTarget::Full
                } else {
                    RedactTarget::Value
                },
            },
        ),
        4 => rule(
            &name,
            RuleSpecKind::Literals {
                // A short literal that is also a suffix of the longer one, so
                // the start-ordered longest-first enumeration and its
                // containment suppression both run.
                literals: vec![
                    seed(&case.text, "secret123").to_owned(),
                    format!(
                        "{}-{}",
                        seed(&case.chars, "sk-"),
                        seed(&case.text, "secret123")
                    ),
                ],
                case_insensitive: case.flag_b,
                left: boundary(&case.chars, case.kind),
                right: boundary(&case.chars, case.count),
            },
        ),
        // A URL is redacted whole, so a capture-preserving replacement and a
        // generic validator are both meaningless on it. The arm below picks
        // those fields for the URL kind specifically; this one supplies the
        // scanner's own lists.
        6 => {
            let schemes = match case.count % 4 {
                0 => vec!["http".to_owned(), "https".to_owned()],
                1 => vec!["FTP".to_owned()],
                2 => vec!["file".to_owned(), "ssh".to_owned()],
                _ => vec![url_scheme(&case.chars)],
            };
            let allow_hosts = match case.allow_mode % 5 {
                0 => Vec::new(),
                1 => vec!["example.com".to_owned()],
                2 => vec!["*.internal.test".to_owned()],
                3 => vec!["[2001:db8::1]".to_owned(), "10.0.0.1".to_owned()],
                _ if case.flag_a && case.flag_b => {
                    vec![format!("https://{}", seed(&case.text, "docs.example.com"))]
                }
                _ => vec!["docs.example.com".to_owned(), "*.example.org".to_owned()],
            };
            rule(
                &name,
                RuleSpecKind::Url {
                    schemes,
                    allow_hosts,
                },
            )
        }
        _ => {
            let key_match = match case.count % 3 {
                0 => KeyMatch::Exact,
                1 => KeyMatch::Segment,
                _ => KeyMatch::Substring,
            };
            rule(
                &name,
                RuleSpecKind::Kv {
                    keys: kv_keys(case),
                    key_match,
                    separators: "._-".to_owned(),
                    anchors: match case.count % 5 {
                        0 => vec![Anchor::Query],
                        1 => vec![Anchor::Conninfo],
                        2 => vec![Anchor::Json],
                        3 => vec![Anchor::Header],
                        _ => vec![
                            Anchor::Query,
                            Anchor::Conninfo,
                            Anchor::Json,
                            Anchor::Header,
                        ],
                    },
                    allow_spaces: case.flag_a,
                    quote_modes: match case.kind % 3 {
                        0 => vec![QuoteMode::Single],
                        1 => vec![QuoteMode::Double, QuoteMode::JsonEscaped],
                        _ => vec![
                            QuoteMode::LibpqSingle,
                            QuoteMode::Double,
                            QuoteMode::Unquoted,
                        ],
                    },
                    case_insensitive: case.flag_b,
                    split_camel_case: key_match == KeyMatch::Segment && case.flag_a,
                    // `separator_equivalence` is legal in exact mode too, so
                    // the whole-key canonicalization lane gets fuzzed.
                    separator_equivalence: matches!(key_match, KeyMatch::Exact | KeyMatch::Segment)
                        && case.flag_a
                        && case.flag_b,
                    case_fold: if case.flag_b && case.count.is_multiple_of(5) {
                        KeyCaseFold::Unicode
                    } else {
                        KeyCaseFold::Ascii
                    },
                    preserve_key: case.flag_a,
                },
            )
        }
    };
    let is_url = matches!(spec.kind, RuleSpecKind::Url { .. });
    spec.priority = i16::from(case.priority);
    spec.stage = case.stage % 4;
    spec.validator = if is_url || case.validator.is_multiple_of(4) {
        None
    } else {
        Some(
            Validator::from_name(
                Validator::NAMES[case.validator as usize % Validator::NAMES.len()],
            )
            .expect("a named validator"),
        )
    };
    spec.replace = match case.replace % 7 {
        0 => None,
        1 => Some(Replace::Literal(format!("<{}>", seed(&case.chars, "x")))),
        2 => Some(Replace::Template("{label}|{rule}".to_owned())),
        3 => Some(Replace::Token(None)),
        4 => Some(Replace::Token(Some("tok".to_owned()))),
        5 => Some(Replace::Drop),
        // A URL has no capture to mask. Masking the whole token keeps the URL
        // lane reachable instead of turning every such iteration into a
        // compile refusal.
        _ if is_url => Some(Replace::Literal("<masked>".to_owned())),
        _ => Some(Replace::MaskCapture(seed(&case.chars, "***").to_owned())),
    };
    let allow_seed = seed(&case.chars, "allowed");
    match case.allow_mode % 4 {
        0 => {}
        1 => {
            spec.allow_exact = vec![
                allow_seed.to_owned(),
                seed(&case.text, "secret123").to_owned(),
            ];
        }
        2 => {
            spec.allow_prefixes = vec![
                allow_seed.to_owned(),
                format!("{allow_seed}-more"),
                seed(&case.text, "sk-").to_owned(),
            ];
        }
        _ => {
            spec.allow_exact = vec![allow_seed.to_owned()];
            spec.allow_prefixes = vec![allow_seed.to_owned(), format!("{allow_seed}-more")];
        }
    }
    spec.allow_case_insensitive = case.allow_case_insensitive;
    spec
}

// --- the contract checks ---------------------------------------------------

/// The input text's char index -> byte offset table (one extra entry for the
/// end), so a codepoint span can be sliced: a wrong unit panics here.
fn byte_offsets(text: &str) -> Vec<usize> {
    let mut offsets: Vec<usize> = text.char_indices().map(|(at, _)| at).collect();
    offsets.push(text.len());
    offsets
}

/// Assert the span report's invariants. `expect_disjoint` is true for a
/// single-stage spec, where resolution guarantees it; a cross-stage report maps
/// each stage's redactions back to input coordinates, so two stages can name
/// the same input span (a later stage's match over an earlier stage's
/// replacement occupies the span that replacement came from).
fn check_spans(
    text: &str,
    spans: &[tors::redactor_impl::SpanInfo],
    expect_disjoint: bool,
) -> Vec<(usize, usize)> {
    let offsets = byte_offsets(text);
    let chars = offsets.len() - 1;
    let mut bytes = Vec::with_capacity(spans.len());
    let mut previous_start = 0usize;
    let mut previous_end = 0usize;
    for span in spans {
        assert!(
            span.start < span.end,
            "an empty span was reported: {span:?} in {text:?}"
        );
        assert!(
            span.end <= chars,
            "span {span:?} is past the text's {chars} characters"
        );
        assert!(
            span.start >= previous_start,
            "spans are not start-ordered: {span:?} after start {previous_start} in \
             {text:?} (all: {spans:?})"
        );
        assert!(
            !expect_disjoint || span.start >= previous_end,
            "spans are not disjoint: {span:?} after end {previous_end} in \
             {text:?} (all: {spans:?})"
        );
        let range = (offsets[span.start], offsets[span.end]);
        // The slice is the codepoint-alignment assertion: a span in the wrong
        // unit (bytes, or an off-by-one) would panic on a multi-byte boundary.
        let slice = &text[range.0..range.1];
        assert!(!slice.is_empty(), "a span sliced to an empty input slice");
        previous_start = span.start;
        previous_end = span.end;
        bytes.push(range);
    }
    bytes
}

/// The sorted, deduplicated labels of a span report: the set `matched_labels`
/// must answer with.
fn sorted_labels(spans: &[SpanInfo]) -> Vec<&str> {
    let mut labels: Vec<&str> = spans.iter().map(|span| span.label.as_str()).collect();
    labels.sort_unstable();
    labels.dedup();
    labels
}

fn check_one(text: &str, specs: Vec<RuleSpec>) {
    let expected_rules = specs.len();
    let single_stage = specs.iter().all(|spec| spec.stage == 0);
    // The one shape whose output is a plain deletion of the reported spans: a
    // single rule that drops its WHOLE match. `context` with
    // `redact_target="value"` drops only its value sub-span (by design), and a
    // frame-preserving literal/token/mask keeps the match's frame around the
    // capture, so those are not whole-span splices.
    let whole_span_drop = expected_rules == 1
        && matches!(specs[0].replace, Some(Replace::Drop))
        && match &specs[0].kind {
            RuleSpecKind::Context { target, .. } => *target == RedactTarget::Full,
            _ => true,
        };
    let redactor = match CompiledRedactor::compile(specs, None, None) {
        Ok(redactor) => redactor,
        Err(err) => {
            // A refusal must carry a message; a compile that only panics is the
            // failure this target exists to catch.
            assert!(
                !err.message().is_empty(),
                "a compile refusal carried an empty message"
            );
            return;
        }
    };
    assert_eq!(redactor.len(), expected_rules, "len() is the rule count");
    assert_eq!(redactor.is_empty(), expected_rules == 0);

    let spans = redactor.find_spans(text, true).expect("no budget set");
    let span_bytes = check_spans(text, &spans, single_stage);

    // `contains` is exactly the fire predicate.
    assert_eq!(
        redactor.contains(text).expect("no input cap set"),
        !spans.is_empty(),
        "contains() disagrees with find_spans() on {text:?}"
    );

    // `matched_labels` is the unresolved scan's classification: the sorted,
    // deduplicated labels of the spans it reports, and non-empty exactly when
    // the fire predicate fires.
    let unresolved = redactor.find_spans(text, false).expect("no budget set");
    let labels = redactor.matched_labels(text).expect("no budget set");
    assert_eq!(
        labels,
        sorted_labels(&unresolved),
        "matched_labels disagrees with the unresolved span labels on {text:?}"
    );
    assert_eq!(
        labels.is_empty(),
        spans.is_empty(),
        "matched_labels disagrees with contains() on {text:?}"
    );

    let out = redactor.scrub(text).expect("no budget set");
    match &out {
        // The documented identity contract: a borrowed return is exactly the
        // text, and a text-identical output is borrowed.
        Cow::Borrowed(s) => assert_eq!(*s, text, "a borrowed scrub returned different text"),
        Cow::Owned(s) => assert_ne!(s.as_str(), text, "an owned scrub changed nothing"),
    }
    if out.as_ref() == text {
        assert!(
            matches!(out, Cow::Borrowed(_)),
            "an unchanged scrub output must be the borrow"
        );
    }

    // The report is the scrub plus the accounting, with the same spans.
    let report = redactor.scrub_report(text).expect("no budget set");
    assert_eq!(
        report.text,
        out.as_ref(),
        "the report's text is not scrub's"
    );
    assert_eq!(
        report.spans, spans,
        "the report's spans are not find_spans'"
    );
    let mut counted: BTreeMap<&str, usize> = BTreeMap::new();
    for span in &report.spans {
        *counted.entry(span.rule.as_str()).or_default() += 1;
    }
    let reported: BTreeMap<&str, usize> = report
        .counts
        .iter()
        .filter(|(_, count)| *count > 0)
        .map(|(rule, count)| (rule.as_str(), *count))
        .collect();
    assert_eq!(
        counted, reported,
        "the per-rule counts are not the span counts"
    );

    // The single-splice contract, asserted where it is unambiguous: one rule
    // that DELETES its span. The output must be the input with exactly the
    // reported spans removed (nothing else rewritten).
    if whole_span_drop {
        let mut rebuilt = String::with_capacity(text.len());
        let mut cursor = 0usize;
        for (start, end) in &span_bytes {
            rebuilt.push_str(&text[cursor..*start]);
            cursor = *end;
        }
        rebuilt.push_str(&text[cursor..]);
        assert_eq!(
            out.as_ref(),
            rebuilt,
            "a one-rule Drop spec did not single-splice its spans on {text:?}"
        );
    }

    // `contains_folded` is exactly `scrub_folded`'s fire predicate, so a
    // non-fire can never have spliced anything, and on a whole-span Drop spec
    // the predicate is observable as a text change (dropping a non-empty span
    // always rewrites the text). Every listed mode runs, so the mode list and
    // the two entry points cannot drift apart.
    for name in tors::fold_impl::MODE_NAMES {
        let mode = tors::fold_impl::Mode::from_name(name).expect("a listed mode parses");
        let fullstop = mode.folds_fullstop();
        let fires = redactor
            .contains_folded(text, mode, fullstop, None)
            .expect("no budget set");
        let folded = redactor
            .scrub_folded(text, mode, fullstop, None)
            .expect("no budget set");
        if !fires {
            assert!(
                folded.as_ref() == text,
                "contains_folded answered no fire for {name:?} but scrub_folded rewrote \
                 {text:?} into {folded:?}"
            );
        }
        if whole_span_drop {
            assert_eq!(
                fires,
                folded.as_ref() != text,
                "contains_folded disagrees with scrub_folded on {text:?} in {name:?}"
            );
        }

        // The span reports are the same pass: a resolved report is non-empty
        // exactly when the fire predicate fires, every span is in-bounds,
        // codepoint-aligned and start-ordered, and on a whole-span Drop spec
        // deleting the reported spans rebuilds the scrub's output.
        let resolved = redactor
            .find_spans_folded(text, mode, fullstop, None, true)
            .expect("no budget set");
        let resolved_bytes = check_spans(text, &resolved, single_stage);
        let unresolved = redactor
            .find_spans_folded(text, mode, fullstop, None, false)
            .expect("no budget set");
        check_spans(text, &unresolved, false);
        assert_eq!(
            fires,
            !resolved.is_empty(),
            "contains_folded disagrees with the resolved find_spans_folded report on \
             {text:?} in {name:?}"
        );
        assert_eq!(
            fires,
            !unresolved.is_empty(),
            "contains_folded disagrees with the unresolved find_spans_folded report on \
             {text:?} in {name:?}"
        );
        // The classification is the same two-lane set, so the fold can only
        // add a label and never remove one.
        assert_eq!(
            redactor
                .matched_labels_folded(text, mode, fullstop, None)
                .expect("no budget set"),
            sorted_labels(&unresolved),
            "matched_labels_folded disagrees with the unresolved folded labels on \
             {text:?} in {name:?}"
        );
        if whole_span_drop {
            let mut rebuilt = String::with_capacity(text.len());
            let mut cursor = 0usize;
            for (start, end) in &resolved_bytes {
                assert!(
                    cursor <= *start,
                    "resolved folded spans overlap on {text:?} in {name:?}"
                );
                rebuilt.push_str(&text[cursor..*start]);
                cursor = *end;
            }
            rebuilt.push_str(&text[cursor..]);
            assert_eq!(
                rebuilt,
                folded.as_ref(),
                "deleting the resolved folded spans did not rebuild scrub_folded's output \
                 on {text:?} in {name:?}"
            );
        }
    }
}

/// The pre-borrow input cap: the exact scalar count accepts, one fewer refuses,
/// and the overflow policy answers only the bounded-work limits — while every
/// span report refuses whatever the policy.
fn check_input_limits(text: &str, specs: impl Fn() -> Vec<RuleSpec>) {
    let scalars = text.chars().count();
    let compile = |max: Option<usize>, policy: LimitPolicy| -> Option<CompiledRedactor> {
        let mut options = CompiledRedactorOptions::default();
        options.max_input_chars = max;
        options.limit_policy = policy;
        match CompiledRedactor::compile_with_options(specs(), options) {
            Ok(redactor) => Some(redactor),
            Err(error) => {
                // A refusal must carry a message; a compile that only panics is
                // the failure this target exists to catch.
                assert!(
                    !error.message().is_empty(),
                    "a compile refusal carried an empty message"
                );
                None
            }
        }
    };
    let mode = tors::fold_impl::Mode::AsciiPrintable;
    let fullstop = mode.folds_fullstop();

    let Some(fit) = compile(Some(scalars), LimitPolicy::Throw) else {
        return;
    };
    assert!(
        fit.scrub(text).is_ok(),
        "the exact scalar cap must accept {text:?}"
    );
    assert!(
        fit.contains(text).is_ok(),
        "the exact scalar cap must accept {text:?}"
    );
    assert!(
        fit.scrub_folded(text, mode, fullstop, None).is_ok(),
        "the exact scalar cap must accept a folded scrub of {text:?}"
    );
    assert!(
        fit.contains_folded(text, mode, fullstop, None).is_ok(),
        "the exact scalar cap must accept a folded predicate on {text:?}"
    );
    assert!(fit.find_spans(text, true).is_ok());
    assert!(fit.find_spans(text, false).is_ok());
    assert!(fit.scrub_report(text).is_ok());
    assert!(fit.matched_labels(text).is_ok());
    assert!(
        fit.matched_labels_folded(text, mode, fullstop, None)
            .is_ok()
    );
    assert!(
        fit.find_spans_folded(text, mode, fullstop, None, true)
            .is_ok()
    );
    assert!(
        fit.find_spans_folded(text, mode, fullstop, None, false)
            .is_ok()
    );

    // The policy cannot change a within-cap answer.
    let Some(redact_fit) = compile(Some(scalars), LimitPolicy::Redact("[overflow]".to_owned()))
    else {
        return;
    };
    assert_eq!(
        fit.scrub(text).expect("within the cap"),
        redact_fit.scrub(text).expect("within the cap"),
        "the overflow policy changed a within-cap scrub of {text:?}"
    );
    assert_eq!(
        fit.find_spans_folded(text, mode, fullstop, None, true)
            .expect("within the cap"),
        redact_fit
            .find_spans_folded(text, mode, fullstop, None, true)
            .expect("within the cap"),
        "the overflow policy changed a within-cap folded report of {text:?}"
    );

    let Some(over) = scalars.checked_sub(1) else {
        return;
    };
    let Some(throw_over) = compile(Some(over), LimitPolicy::Throw) else {
        return;
    };
    let refused_by_throw = [
        ("scrub", throw_over.scrub(text).map(|_| ())),
        ("contains", throw_over.contains(text).map(|_| ())),
        (
            "matched_labels",
            throw_over.matched_labels(text).map(|_| ()),
        ),
        (
            "matched_labels_folded",
            throw_over
                .matched_labels_folded(text, mode, fullstop, None)
                .map(|_| ()),
        ),
        ("find_spans", throw_over.find_spans(text, true).map(|_| ())),
        (
            "find_spans_unresolved",
            throw_over.find_spans(text, false).map(|_| ()),
        ),
        ("scrub_report", throw_over.scrub_report(text).map(|_| ())),
        (
            "scrub_folded",
            throw_over
                .scrub_folded(text, mode, fullstop, None)
                .map(|_| ()),
        ),
        (
            "contains_folded",
            throw_over
                .contains_folded(text, mode, fullstop, None)
                .map(|_| ()),
        ),
        (
            "find_spans_folded",
            throw_over
                .find_spans_folded(text, mode, fullstop, None, true)
                .map(|_| ()),
        ),
        (
            "find_spans_folded_unresolved",
            throw_over
                .find_spans_folded(text, mode, fullstop, None, false)
                .map(|_| ()),
        ),
    ];
    for (label, result) in refused_by_throw {
        assert_input_limited(result, label, text);
    }

    let Some(redact_over) = compile(Some(over), LimitPolicy::Redact("[overflow]".to_owned()))
    else {
        return;
    };
    // A fold argument the mode cannot honour is a bad argument, never an
    // overflow either policy could answer as a redaction.
    for (policy, redactor) in [("throw", &throw_over), ("redact", &redact_over)] {
        let invalid_fold = redactor
            .scrub_folded(text, mode, true, None)
            .expect_err("an incoherent fold_fullstop refuses");
        assert_eq!(
            invalid_fold.kind(),
            RedactorErrorKind::Refused,
            "{policy}: {}",
            invalid_fold.message()
        );
    }

    assert_eq!(
        redact_over.scrub(text).expect("the policy answers"),
        "[overflow]",
        "the redact policy must answer an over-cap scrub of {text:?}"
    );
    assert_eq!(
        redact_over
            .scrub_folded(text, mode, fullstop, None)
            .expect("the policy answers"),
        "[overflow]",
        "the redact policy must answer an over-cap folded scrub of {text:?}"
    );
    assert!(
        redact_over.contains(text).expect("the policy answers"),
        "the redact policy must fail closed on {text:?}"
    );
    assert!(
        redact_over
            .contains_folded(text, mode, fullstop, None)
            .expect("the policy answers"),
        "the redact policy must fail closed on {text:?}"
    );
    for (label, result) in [
        ("find_spans", redact_over.find_spans(text, true).map(|_| ())),
        (
            "find_spans_unresolved",
            redact_over.find_spans(text, false).map(|_| ()),
        ),
        ("scrub_report", redact_over.scrub_report(text).map(|_| ())),
        (
            "matched_labels",
            redact_over.matched_labels(text).map(|_| ()),
        ),
        (
            "matched_labels_folded",
            redact_over
                .matched_labels_folded(text, mode, fullstop, None)
                .map(|_| ()),
        ),
        (
            "find_spans_folded",
            redact_over
                .find_spans_folded(text, mode, fullstop, None, true)
                .map(|_| ()),
        ),
        (
            "find_spans_folded_unresolved",
            redact_over
                .find_spans_folded(text, mode, fullstop, None, false)
                .map(|_| ()),
        ),
    ] {
        assert_input_limited(result, label, text);
    }

    // An overflow replacement equal to the input keeps the borrowed identity.
    let Some(identity) = compile(Some(over), LimitPolicy::Redact(text.to_owned())) else {
        return;
    };
    let out = identity.scrub(text).expect("the policy answers");
    assert!(
        matches!(out, Cow::Borrowed(borrowed) if borrowed == text),
        "an equal overflow replacement did not preserve the borrow on {text:?}"
    );
    let folded = identity
        .scrub_folded(text, mode, fullstop, None)
        .expect("the policy answers");
    assert!(
        matches!(folded, Cow::Borrowed(borrowed) if borrowed == text),
        "an equal overflow replacement did not preserve the folded borrow on {text:?}"
    );
}

fn assert_input_limited(result: std::result::Result<(), RedactorError>, label: &str, text: &str) {
    let error = result.err().unwrap_or_else(|| {
        panic!("{label} accepted an over-cap input that must be refused: {text:?}")
    });
    assert_eq!(
        error.kind(),
        RedactorErrorKind::InputLimitExceeded,
        "{label} reported the wrong refusal for {text:?}: {}",
        error.message()
    );
}

/// A converged output stays inside `B = max(8N, 64 KiB, 2 * L0)`, with
/// `L0` measured in the same raw or folded lane as the output.
fn check_round_growth(text: &str, out: &str, round0: &str, max_rounds: usize) {
    if max_rounds == 1 {
        return;
    }
    let proportional = text
        .len()
        .checked_mul(8)
        .expect("a converged scan has a representable input growth bound");
    let round0_proportional = round0
        .len()
        .checked_mul(2)
        .expect("a converged scan has a representable first-round growth bound");
    let bound = proportional.max(64 * 1024).max(round0_proportional);
    assert!(
        out.len() <= bound,
        "a converged multi-round output of {} bytes passed the {bound}-byte ceiling for {text:?}",
        out.len()
    );
}

/// The multi-round contract: each lane either reaches a fixed point inside
/// its growth ceiling or refuses `RoundLimitExceeded`. Folding can reveal a
/// changing match where the raw lane has none, so the lanes need not agree on
/// success. Within the raw lane, the report stays the scrub plus the same
/// resolved span list; both lanes check their own spans and borrowed identity.
fn check_multi_round(text: &str, specs: impl Fn() -> Vec<RuleSpec>, max_rounds: usize) {
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = max_rounds;
    let redactor = match CompiledRedactor::compile_with_options(specs(), options) {
        Ok(redactor) => redactor,
        Err(error) => {
            assert!(
                !error.message().is_empty(),
                "a compile refusal carried an empty message"
            );
            return;
        }
    };
    let mode = tors::fold_impl::Mode::AsciiPrintable;
    let fullstop = mode.folds_fullstop();

    match (
        redactor.scrub(text),
        redactor.scrub_report(text),
        redactor.find_spans(text, true),
    ) {
        (Ok(out), Ok(report), Ok(spans)) => {
            assert_eq!(
                report.text,
                out.as_ref(),
                "the report's text is not the multi-round scrub's on {text:?}"
            );
            assert_eq!(
                report.spans, spans,
                "the report's spans are not the multi-round find_spans' on {text:?}"
            );
            check_spans(text, &report.spans, false);
            if out.as_ref() == text {
                assert!(
                    matches!(out, Cow::Borrowed(_)),
                    "an unchanged multi-round output must be the borrow on {text:?}"
                );
            }
            if max_rounds > 1 {
                let single = CompiledRedactor::compile(specs(), None, None)
                    .expect("the same specs compile with their defaults");
                let round0 = single.scrub(text).expect("no limit is configured");
                check_round_growth(text, &out, &round0, max_rounds);
                assert_eq!(
                    redactor
                        .scrub(&out)
                        .expect("a converged output stays converged"),
                    out,
                    "a converged multi-round scrub was not a fixed point on {text:?}"
                );
            }
        }
        (Err(out), Err(report), Err(spans)) => {
            for (method, error) in [
                ("scrub", out),
                ("scrub_report", report),
                ("find_spans", spans),
            ] {
                assert_eq!(
                    error.kind(),
                    RedactorErrorKind::RoundLimitExceeded,
                    "{method} refused for another reason on {text:?}: {}",
                    error.message()
                );
            }
        }
        (out, report, spans) => panic!(
            "raw multi-round methods disagreed on {text:?}: scrub={out:?}, \
             report={report:?}, spans={spans:?}"
        ),
    }

    match (
        redactor.scrub_folded(text, mode, fullstop, None),
        redactor.find_spans_folded(text, mode, fullstop, None, true),
    ) {
        (Ok(out), Ok(spans)) => {
            check_spans(text, &spans, false);
            if out.as_ref() == text {
                assert!(
                    matches!(out, Cow::Borrowed(_)),
                    "an unchanged folded multi-round output must be the borrow on {text:?}"
                );
            }
            if max_rounds > 1 {
                let single = CompiledRedactor::compile(specs(), None, None)
                    .expect("the same specs compile with their defaults");
                let round0 = single
                    .scrub_folded(text, mode, fullstop, None)
                    .expect("no limit is configured");
                check_round_growth(text, &out, &round0, max_rounds);
                assert_eq!(
                    redactor
                        .scrub_folded(&out, mode, fullstop, None)
                        .expect("a converged folded output stays converged"),
                    out,
                    "a converged folded multi-round scrub was not a fixed point on {text:?}"
                );
            }
        }
        (Err(out), Err(spans)) => {
            for (method, error) in [("scrub_folded", out), ("find_spans_folded", spans)] {
                assert_eq!(
                    error.kind(),
                    RedactorErrorKind::RoundLimitExceeded,
                    "{method} refused for another reason on {text:?}: {}",
                    error.message()
                );
            }
        }
        (out, spans) => panic!(
            "folded multi-round methods disagreed on {text:?}: \
             scrub_folded={out:?}, spans={spans:?}"
        ),
    }
}

/// The round accounting that no-op suppression and the span budget share: a
/// self-idempotent rule charges one span across every round, while a genuinely
/// second changing edit is refused once the budget is spent.
fn check_round_span_budget() {
    let kv = rule(
        "kv",
        RuleSpecKind::Kv {
            keys: vec!["password".to_owned()],
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: vec![Anchor::Query, Anchor::Conninfo],
            allow_spaces: false,
            quote_modes: vec![QuoteMode::Single, QuoteMode::Double, QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = 2;
    options.max_spans = Some(1);
    let redactor = CompiledRedactor::compile_with_options(vec![kv], options)
        .expect("the self-idempotent spec compiles");
    let report = redactor
        .scrub_report("password=hunter2")
        .expect("one charged span fits a budget of one");
    assert_eq!(
        report.counts,
        vec![("kv".to_owned(), 1)],
        "the repeated no-op match was charged a second time"
    );
    assert_eq!(
        report.spans.len(),
        1,
        "the repeated no-op match added a span"
    );

    let rewrite = |name: &str, stage: u8, from: &str, to: &str| {
        let mut spec = rule(
            name,
            RuleSpecKind::Literals {
                literals: vec![from.to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        spec.stage = stage;
        spec.replace = Some(Replace::Literal(to.to_owned()));
        spec
    };
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = 2;
    options.max_spans = Some(1);
    let tight = CompiledRedactor::compile_with_options(
        vec![
            rewrite("grow", 1, "G", "XY"),
            rewrite("expand", 0, "XY", "abcdefghijkl"),
        ],
        options,
    )
    .expect("the cascade compiles");
    let error = tight
        .scrub("G")
        .expect_err("the second changing span is refused");
    assert_eq!(error.kind(), RedactorErrorKind::SpanLimitExceeded);
}

/// Folding can reveal a changing rule where the raw lane has no match. That
/// lane may refuse its round budget while the raw lane is already converged.
fn check_folded_round_lane_independence() {
    let specs = || {
        let mut spec = rule(
            "double",
            RuleSpecKind::Literals {
                literals: vec!["ab".to_owned()],
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
            },
        );
        spec.replace = Some(Replace::Literal("abab".to_owned()));
        vec![spec]
    };
    check_multi_round("a\u{200b}b", specs, 2);
}

// --- multi-stage folded monotonicity cells and oracle ----------------------

/// One kv rule in a staged pipeline, with the replacement defaults shared by
/// the folded monotonicity cells.
fn staged_kv(
    name: &str,
    keys: &[&str],
    stage: u8,
    anchors: &[Anchor],
    allow_spaces: bool,
) -> RuleSpec {
    let mut spec = rule(
        name,
        RuleSpecKind::Kv {
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            key_match: KeyMatch::Exact,
            separators: "._-".to_owned(),
            anchors: anchors.to_vec(),
            allow_spaces,
            quote_modes: vec![QuoteMode::Unquoted],
            case_insensitive: true,
            split_camel_case: false,
            separator_equivalence: false,
            case_fold: KeyCaseFold::Ascii,
            preserve_key: true,
        },
    );
    spec.stage = stage;
    spec
}

/// One builtin rule in a staged pipeline.
fn staged_builtin(name: &str, builtin: &str, stage: u8) -> RuleSpec {
    let mut spec = rule(
        name,
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
        },
    );
    spec.stage = stage;
    spec
}

/// One maximal token-tail prefix rule in a staged pipeline.
fn staged_prefix(name: &str, prefix: &str, min_tail: usize, stage: u8) -> RuleSpec {
    let mut spec = rule(
        name,
        RuleSpecKind::Prefix {
            prefixes: vec![prefix.to_owned()],
            min_tail,
            max_tail: None,
            maximal: true,
            tail_charset: Charset::Token,
            case_insensitive: false,
            left: Boundary::Token,
            right: Boundary::None,
            escape_carveouts: false,
        },
    );
    spec.stage = stage;
    spec
}

/// One literal rule in a staged pipeline.
fn staged_literals(name: &str, literals: &[&str], stage: u8) -> RuleSpec {
    let mut spec = rule(
        name,
        RuleSpecKind::Literals {
            literals: literals.iter().map(|value| (*value).to_owned()).collect(),
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    );
    spec.stage = stage;
    spec
}

/// One folded monotonicity cell: every named secret must stay out of the
/// folded output, the output must equal its safe expected text, it must be a
/// one-call fixed point, and the fire predicate must agree.
fn assert_folded_cell(
    redactor: &CompiledRedactor,
    label: &str,
    text: &str,
    mode: tors::fold_impl::Mode,
    expected: &str,
    secrets: &[&str],
) {
    let fullstop = mode.folds_fullstop();
    let out = redactor
        .scrub_folded(text, mode, fullstop, None)
        .expect("no budget set");
    for secret in secrets {
        assert!(
            !out.contains(secret),
            "{label} leaked {secret:?} in {mode:?}: text={text:?} out={out:?}"
        );
    }
    assert_eq!(out.as_ref(), expected, "{label} in {mode:?} on {text:?}");
    assert_eq!(
        redactor
            .scrub_folded(&out, mode, fullstop, None)
            .expect("no budget set"),
        out,
        "{label} was not a one-call fixed point in {mode:?}: out={out:?}"
    );
    assert!(
        redactor
            .contains_folded(text, mode, fullstop, None)
            .expect("no budget set"),
        "{label} did not fire the folded predicate in {mode:?}: text={text:?}"
    );
}

/// Fixed regression cells for the five multi-stage folded monotonicity
/// mechanisms: fold-glued overrun across deleted separators, deletion-gap
/// boundary erasure, fold-only earlier-stage fire, non-separator fold overlap,
/// and replacement-created anchors (including single-stage multi-round).
fn check_folded_monotonicity_cells() {
    use tors::fold_impl::{Mode, StripMode};

    // Fold-glued overrun across deleted separators: the earlier folded match
    // consumes the later stage's anchor and must keep its secret out.
    let redactor = CompiledRedactor::compile(
        vec![
            staged_builtin("oauth", "log:oauth_tokens", 0),
            staged_kv(
                "password_kv",
                &["password"],
                1,
                &[Anchor::Header, Anchor::Conninfo],
                true,
            ),
        ],
        None,
        None,
    )
    .expect("compiles");
    assert_folded_cell(
        &redactor,
        "oauth-then-password",
        "access_token: tok123\npassword: pwd123",
        Mode::AsciiPrintable,
        "access_token: ***",
        &["tok123", "pwd123"],
    );

    // Fold-only earlier-stage fire: an invisible split makes the earlier rule
    // match only after folding.
    let redactor = CompiledRedactor::compile(
        vec![
            staged_kv(
                "token_kv",
                &["token"],
                0,
                &[Anchor::Query, Anchor::Conninfo],
                true,
            ),
            staged_kv(
                "password_kv",
                &["password"],
                1,
                &[Anchor::Query, Anchor::Conninfo],
                true,
            ),
        ],
        None,
        None,
    )
    .expect("compiles");
    assert_folded_cell(
        &redactor,
        "fold-only-kv",
        "token: t\u{200b}ok123\npassword: pwd123",
        Mode::AsciiPrintable,
        "token: ***",
        &["tok123", "pwd123"],
    );

    // Deletion-gap boundary erasure: the earlier fixed-width drop removes the
    // newline and boundary, and the later kv frame must survive around the
    // masked value.
    let mut fixed = staged_prefix("tok", "tok-", 3, 0);
    if let RuleSpecKind::Prefix {
        maximal, max_tail, ..
    } = &mut fixed.kind
    {
        *maximal = false;
        *max_tail = Some(3);
    }
    let redactor = CompiledRedactor::compile(
        vec![
            fixed,
            staged_kv("password_kv", &["password"], 1, &[Anchor::Header], true),
        ],
        None,
        None,
    )
    .expect("compiles");
    assert_folded_cell(
        &redactor,
        "deletion-gap-boundary",
        "tok-123\npassword: pwd123",
        Mode::AsciiPrintable,
        "***password: ***",
        &["123", "pwd123"],
    );

    // Non-separator fold overlap: an invisible inside a literal lets the
    // earlier stage consume part of the later kv key.
    let mut pw = staged_kv("pw", &["password"], 1, &[], true);
    if let RuleSpecKind::Kv { key_match, .. } = &mut pw.kind {
        *key_match = KeyMatch::Segment;
    }
    let redactor = CompiledRedactor::compile(
        vec![staged_literals("bad", &["foo_pass"], 0), pw],
        None,
        None,
    )
    .expect("compiles");
    assert_folded_cell(
        &redactor,
        "non-separator-overlap",
        "f\u{200b}oo_password: pwd123",
        Mode::Strip(StripMode::Minimal),
        "***",
        &["pwd123"],
    );

    // Replacement-created anchor across stages.
    let mut wide = staged_prefix("wide", "sk-", 4, 0);
    wide.replace = Some(Replace::Literal("***".to_owned()));
    let mut plant = staged_prefix("plant", "sk-", 1, 0);
    plant.replace = Some(Replace::Literal("password:".to_owned()));
    let redactor = CompiledRedactor::compile(
        vec![
            wide,
            plant,
            staged_kv(
                "password_kv",
                &["password"],
                1,
                &[Anchor::Header, Anchor::Conninfo],
                true,
            ),
        ],
        None,
        None,
    )
    .expect("compiles");
    assert_folded_cell(
        &redactor,
        "replacement-anchor-multistage",
        "sk-a\tpwd:secret",
        Mode::AsciiPrintable,
        "***",
        &["secret"],
    );
}

/// The general folded oracle must still run when libFuzzer supplies fewer
/// bytes than the structured case's fields would otherwise require.
fn check_fold_monotonicity_short_input() {
    let case = FoldMonotonicCase::arbitrary(&mut Unstructured::new(&[]))
        .expect("an exhausted input still produces a folded monotonicity case");
    check_fold_monotonic_case(&case);
}

/// One generated literal rule for the multi-stage monotonicity oracle.
#[derive(Debug, Arbitrary)]
struct FoldRuleCase {
    stage: u8,
    case_insensitive: bool,
    literal_seed: String,
}

impl FoldRuleCase {
    fn literal(&self, index: usize) -> String {
        let cleaned: String = self
            .literal_seed
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .take(4)
            .collect();
        if cleaned.is_empty() {
            ["ab", "cd", "ef", "gh"][index % 4].to_owned()
        } else {
            cleaned
        }
    }
}

/// A generated multi-stage whole-span literal/drop case.
#[derive(Debug, Arbitrary)]
struct FoldMonotonicCase {
    rules: [FoldRuleCase; 3],
    text_seed: String,
    max_rounds: u8,
}

fn between_chars(literal: &str, separator: char) -> String {
    let mut out = String::new();
    for (index, ch) in literal.chars().enumerate() {
        if index > 0 {
            out.push(separator);
        }
        out.push(ch);
    }
    out
}

fn fullwidth(literal: &str) -> String {
    literal
        .chars()
        .map(|c| char::from_u32(c as u32 + 0xFEE0).unwrap_or(c))
        .collect()
}

/// The generated text over the literals' own alphabet plus fold-sensitive
/// separators: sanitized filler characters and each rule literal in plain,
/// uppercase, zero-width-split, tab-split, newline-split, and fullwidth
/// spellings.
fn fold_monotonic_text(case: &FoldMonotonicCase, literals: &[String]) -> String {
    let mut text = String::new();
    let filler: String = case
        .text_seed
        .chars()
        .filter(|c| {
            c.is_ascii_alphanumeric()
                || matches!(c, ' ' | '\t' | '\n' | '\r' | '.' | '_' | '-' | ':' | '=')
                || *c == '\u{200b}'
                || *c == '\u{ad}'
        })
        .map(|c| c.to_ascii_lowercase())
        .take(32)
        .collect();
    text.push_str(&filler);
    let separators = ["", " ", "\n", "\t", "\u{200b}", "\r\n"];
    for (index, literal) in literals.iter().enumerate() {
        let variants = [
            literal.clone(),
            literal.to_ascii_uppercase(),
            between_chars(literal, '\u{200b}'),
            between_chars(literal, '\t'),
            between_chars(literal, '\n'),
            fullwidth(literal),
        ];
        for variant in variants {
            let separator = separators[(index + text.len()) % separators.len()];
            text.push_str(separator);
            text.push_str(&variant);
        }
    }
    text
}

/// General multi-stage folded monotonicity oracle on unambiguous whole-span
/// literal/drop specs: every raw resolved source interval must be covered by
/// the union of folded resolved intervals in every fold mode. Whole-span drops
/// keep provenance unambiguous (no custom echoing replacement or
/// frame-preserving capture can legitimately leave bytes in place).
fn check_fold_monotonic_case(case: &FoldMonotonicCase) {
    let mut specs: Vec<RuleSpec> = case
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule_case)| {
            let mut spec = rule(
                &format!("oracle{index}"),
                RuleSpecKind::Literals {
                    literals: vec![rule_case.literal(index)],
                    case_insensitive: rule_case.case_insensitive,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            );
            spec.stage = rule_case.stage % 4;
            spec.replace = Some(Replace::Drop);
            spec
        })
        .collect();
    if specs.iter().all(|spec| spec.stage == specs[0].stage) {
        specs.last_mut().expect("three rules").stage = (specs[0].stage + 1) % 4;
    }
    let literals: Vec<String> = case
        .rules
        .iter()
        .enumerate()
        .map(|(index, rule_case)| rule_case.literal(index))
        .collect();
    let text = fold_monotonic_text(case, &literals);
    let mut options = CompiledRedactorOptions::default();
    options.max_rounds = 1 + usize::from(case.max_rounds % 3);
    let redactor = CompiledRedactor::compile_with_options(specs, options)
        .expect("generated whole-span literal/drop specs compile");
    let raw_out = match redactor.scrub(&text) {
        Ok(out) => out,
        Err(error) => {
            assert_eq!(
                error.kind(),
                RedactorErrorKind::RoundLimitExceeded,
                "raw scrub refused for an unexpected reason on {text:?}: {}",
                error.message()
            );
            for name in tors::fold_impl::MODE_NAMES {
                let mode = tors::fold_impl::Mode::from_name(name).expect("a listed mode parses");
                let fullstop = mode.folds_fullstop();
                match redactor.scrub_folded(&text, mode, fullstop, None) {
                    Ok(_) => {
                        redactor
                            .find_spans_folded(&text, mode, fullstop, None, true)
                            .expect("folded report agrees with an answered folded scrub");
                    }
                    Err(error) => {
                        assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
                        let report = redactor
                            .find_spans_folded(&text, mode, fullstop, None, true)
                            .expect_err("folded report must refuse when folded scrub refuses");
                        assert_eq!(report.kind(), RedactorErrorKind::RoundLimitExceeded);
                    }
                }
            }
            return;
        }
    };
    let raw_spans = redactor
        .find_spans(&text, true)
        .expect("raw span report agrees with an answered raw scrub");
    assert!(
        !raw_spans.is_empty(),
        "generated text must exercise the raw literal pipeline: {text:?}"
    );
    let raw_bytes = check_spans(&text, &raw_spans, false);
    for name in tors::fold_impl::MODE_NAMES {
        let mode = tors::fold_impl::Mode::from_name(name).expect("a listed mode parses");
        let fullstop = mode.folds_fullstop();
        let folded = match redactor.scrub_folded(&text, mode, fullstop, None) {
            Ok(folded) => folded,
            Err(error) => {
                assert_eq!(error.kind(), RedactorErrorKind::RoundLimitExceeded);
                let report = redactor
                    .find_spans_folded(&text, mode, fullstop, None, true)
                    .expect_err("folded report must refuse when folded scrub refuses");
                assert_eq!(report.kind(), RedactorErrorKind::RoundLimitExceeded);
                continue;
            }
        };
        assert!(
            folded.len() <= raw_out.len(),
            "a whole-span drop folded scrub grew past the raw scrub in {name}: \
             text={text:?} raw={raw_out:?} folded={folded:?}"
        );
        let folded_spans = redactor
            .find_spans_folded(&text, mode, fullstop, None, true)
            .expect("folded report agrees with an answered folded scrub");
        let folded_bytes = check_spans(&text, &folded_spans, false);
        let mut intervals = folded_bytes;
        intervals.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in intervals {
            match merged.last_mut() {
                Some(last) if start <= last.1 => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        for (raw_start, raw_end) in &raw_bytes {
            let covered = merged
                .iter()
                .any(|&(start, end)| start <= *raw_start && end >= *raw_end);
            assert!(
                covered,
                "a raw resolved span was not covered by folded resolved spans in \
                 {name}: raw=({raw_start},{raw_end}) raw_all={raw_bytes:?} \
                 folded={merged:?} text={text:?}"
            );
        }
    }
}

/// The checked `max_spans` budget: the exact redaction count succeeds and one
/// below it raises, so the budget can never silently truncate.
fn check_max_spans() {
    let specs = || {
        vec![rule(
            "budget",
            RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 4,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::TokenDot,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        )]
    };
    let exact = CompiledRedactor::compile(specs(), None, Some(2)).expect("compiles");
    assert!(
        exact.scrub("sk-aaaa sk-bbbb").is_ok(),
        "a 2-redaction input fits a budget of 2"
    );
    let tight = CompiledRedactor::compile(specs(), None, Some(1)).expect("compiles");
    assert!(
        tight.scrub("sk-aaaa sk-bbbb").is_err(),
        "a 2-redaction input must not pass a budget of 1"
    );
    assert!(
        tight.scrub("sk-aaaa").is_ok(),
        "a 1-redaction input fits a budget of 1"
    );
}

/// Assert one configuration fires on `text` and is a fixed point afterwards.
fn assert_idempotent(redactor: &CompiledRedactor, text: &str) {
    let once = redactor.scrub(text).expect("no budget").into_owned();
    assert_ne!(once, text, "the idempotence lane never fired on {text:?}");
    let twice = redactor.scrub(&once).expect("no budget");
    assert!(
        matches!(twice, Cow::Borrowed(_)) && twice.as_ref() == once,
        "a non-retriggering config was not idempotent: {once:?} -> {twice:?}"
    );
}

/// Non-retriggering configurations are fixed points: a built-in rule masked
/// to `***` and one literal placeholder that cannot contain its own
/// marker. The widest userinfo mode re-matches the `***` userinfo it spliced
/// (its span is still a candidate) but splices back to the same text, which
/// [`CompiledRedactor::scrub`] normalizes to the borrow.
fn check_idempotence() {
    let placeholder_spec = {
        let mut spec = rule(
            "sk",
            RuleSpecKind::Prefix {
                prefixes: vec!["sk-".to_owned()],
                min_tail: 4,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::TokenDot,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        spec.replace = Some(Replace::Literal("<redacted>".to_owned()));
        spec
    };
    let placeholder =
        CompiledRedactor::compile(vec![placeholder_spec], None, None).expect("compiles");
    for (builtin, text) in [
        (
            "log:uri_userinfo",
            "see https://user:pass@host/var/app/file.py now",
        ),
        (
            "log:uri_userinfo_full",
            "see https://token@host/var/app/file.py now",
        ),
        (
            "log:bare_bearer",
            "curl -H 'Bearer status-secret' https://example.com",
        ),
        // The strict header lane resolves one credential, so the prose after a
        // Hawk parameter list survives and the masked value is a fixed point.
        (
            "log:auth_headers_strict",
            "Authorization: Hawk id=\"abc\", mac=\"secret\" db connection dropped",
        ),
        ("log:all", "Bearer status-secret"),
        (
            "secret:all",
            "commit 0123456789abcdef0123456789abcdef01234567",
        ),
        ("pii:all", "mail a@b.co card 4111111111111111"),
    ] {
        let spec = rule(
            "log",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
            },
        );
        let redactor = CompiledRedactor::compile(vec![spec], None, None).expect("compiles");
        assert_idempotent(&redactor, text);
    }
    assert_idempotent(&placeholder, "a sk-abc12345 b");
}

/// Same-value overlap resolution: frame-preserving JSON array values,
/// folded leading invisibles, incompatible bridge poisoning, capture
/// coverage, and inner-substring containment all hold on the real compiled
/// engine. Each fixed cell asserts exact outputs and spans in addition to
/// the general invariants `check_one` and `check_multi_round` verify.
fn check_same_value_overlap_resolution() {
    fn json_array_context(name: &str, priority: i16, peel: bool) -> RuleSpec {
        let mut segments = vec![
            Seg::Literal {
                value: " [\"".to_owned(),
                case_insensitive: false,
                capture: false,
            },
            Seg::Repeat {
                item: Box::new(Seg::Run {
                    charset: Charset::from_chars(
                        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789=;/ _.-",
                    )
                    .expect("ASCII custom charset"),
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: false,
                }),
                min: 1,
                max: 16,
                sep: Some("\", \"".to_owned()),
                capture: false,
            },
            Seg::Literal {
                value: "\"]".to_owned(),
                case_insensitive: false,
                capture: false,
            },
        ];
        if peel {
            segments.push(Seg::Run {
                charset: Charset::NonWsDelim,
                min: 1,
                max: Some(1),
                maximal: true,
                capture: false,
            });
        }
        let mut spec = rule(
            name,
            RuleSpecKind::Context {
                phrases: vec!["set-cookie\"".to_owned(), "x-api-key\"".to_owned()],
                value_segments: segments,
                sep_chars: ":".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: true,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Value,
            },
        );
        spec.priority = priority;
        spec.replace = Some(Replace::Literal(" \"***\"".to_owned()));
        spec
    }

    let json_specs = || {
        vec![
            json_array_context("full_array", 4, false),
            json_array_context("prefix_peel", 3, true),
        ]
    };
    let samples = [
        (
            "{\"set-cookie\": [\"session=abc; Path=/\"]}",
            "{\"set-cookie\": \"***\"}",
            (2usize, 38usize),
        ),
        (
            "{\"headers\": {\"x-api-key\": [\"k1\", \"k2\"]}, \"status\": 200}",
            "{\"headers\": {\"x-api-key\": \"***\"}, \"status\": 200}",
            (14usize, 38usize),
        ),
    ];
    for (text, expected, (start, end)) in samples {
        let redactor = CompiledRedactor::compile(json_specs(), None, None).expect("compiles");
        assert_eq!(redactor.scrub(text).expect("no budget set"), expected);
        let report = redactor.scrub_report(text).expect("no budget set");
        assert_eq!(report.text, expected);
        assert_eq!(report.spans.len(), 1);
        assert_eq!((report.spans[0].start, report.spans[0].end), (start, end));
        assert_eq!(report.spans[0].rule, "full_array");
        let unresolved = redactor.find_spans(text, false).expect("no budget set");
        assert_eq!(unresolved.len(), 2);
        for name in tors::fold_impl::MODE_NAMES {
            let mode = tors::fold_impl::Mode::from_name(name).expect("a listed mode parses");
            let fullstop = mode.folds_fullstop();
            assert_eq!(
                redactor
                    .scrub_folded(text, mode, fullstop, None)
                    .expect("no budget set"),
                expected,
                "folded parity in {name}"
            );
        }
        assert!(matches!(
            redactor.scrub(expected).expect("no budget set"),
            Cow::Borrowed(fixed) if fixed == expected
        ));
        check_one(text, json_specs());
        check_multi_round(text, json_specs, 2);
    }

    let leading = "{\"\u{200b}set-cookie\": [\"session=abc; Path=/\"]}";
    let expected_leading = "{\"\u{200b}set-cookie\": \"***\"}";
    let redactor = CompiledRedactor::compile(json_specs(), None, None).expect("compiles");
    assert_eq!(
        redactor
            .scrub_folded(leading, tors::fold_impl::Mode::AsciiPrintable, false, None)
            .expect("no budget set"),
        expected_leading
    );
    check_one(leading, json_specs());

    fn value_rule(name: &str, max: usize, priority: i16) -> RuleSpec {
        let mut spec = rule(
            name,
            RuleSpecKind::Context {
                phrases: vec!["key".to_owned()],
                value_segments: vec![Seg::Run {
                    charset: Charset::Alpha,
                    min: 1,
                    max: Some(max),
                    maximal: true,
                    capture: false,
                }],
                sep_chars: ":".to_owned(),
                max_sep_bytes: 1,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                target: RedactTarget::Value,
            },
        );
        spec.priority = priority;
        spec
    }
    let bridge_specs = || {
        vec![
            value_rule("a", 3, 4),
            value_rule("b", 6, 3),
            rule(
                "c",
                RuleSpecKind::Literals {
                    literals: vec!["defghij".to_owned()],
                    case_insensitive: false,
                    left: Boundary::None,
                    right: Boundary::None,
                },
            ),
        ]
    };
    let bridge_text = "key:abcdefghij";
    let redactor = CompiledRedactor::compile(bridge_specs(), None, None).expect("compiles");
    assert_eq!(redactor.scrub(bridge_text).expect("no budget set"), "***");
    let bridge_report = redactor.scrub_report(bridge_text).expect("no budget set");
    assert_eq!(bridge_report.spans.len(), 1);
    assert_eq!(
        (bridge_report.spans[0].start, bridge_report.spans[0].end),
        (0, 14)
    );
    check_one(bridge_text, bridge_specs());

    let anchor_text = "alice@example.com: secret123";
    let anchor_specs = || {
        let mut anchor = rule(
            "anchor",
            RuleSpecKind::Context {
                phrases: vec!["alice@example.com".to_owned()],
                value_segments: vec![Seg::Run {
                    charset: Charset::Token,
                    min: 1,
                    max: None,
                    maximal: true,
                    capture: false,
                }],
                sep_chars: ": ".to_owned(),
                max_sep_bytes: 2,
                case_insensitive: false,
                left: Boundary::None,
                right: Boundary::None,
                target: RedactTarget::Value,
            },
        );
        anchor.priority = 10;
        let email = rule(
            "email",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("pii:contact_email").expect("a known builtin"),
            },
        );
        vec![anchor, email]
    };
    assert_eq!(
        CompiledRedactor::compile(anchor_specs(), None, None)
            .expect("compiles")
            .scrub(anchor_text)
            .expect("no budget set"),
        "***"
    );
    check_one(anchor_text, anchor_specs());

    let override_text = "azxdev_1234567890abcdef12345678";
    let override_specs = || {
        let mut keep = rule(
            "token_keep",
            RuleSpecKind::Prefix {
                prefixes: vec!["azxdev_".to_owned()],
                min_tail: 8,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Token,
                case_insensitive: false,
                left: Boundary::Token,
                right: Boundary::None,
                escape_carveouts: false,
            },
        );
        keep.priority = 10;
        keep.replace = Some(Replace::MaskCapture("***".to_owned()));
        let secrets = rule(
            "secrets",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse("secret:all").expect("a known builtin"),
            },
        );
        vec![keep, secrets]
    };
    assert_eq!(
        CompiledRedactor::compile(override_specs(), None, None)
            .expect("compiles")
            .scrub(override_text)
            .expect("no budget set"),
        "azxdev_***"
    );
    check_one(override_text, override_specs());

    let prefix_text = "api-key-12345";
    let prefix_specs = || {
        vec![rule(
            "p",
            RuleSpecKind::Prefix {
                prefixes: vec!["key".to_owned(), "api-key-".to_owned()],
                min_tail: 4,
                max_tail: None,
                maximal: true,
                tail_charset: Charset::Token,
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::None,
                escape_carveouts: false,
            },
        )]
    };
    assert_eq!(
        CompiledRedactor::compile(prefix_specs(), None, None)
            .expect("compiles")
            .scrub(prefix_text)
            .expect("no budget set"),
        "***"
    );
    check_one(prefix_text, prefix_specs());

    let context_text = "set-cookie: abcd";
    let context_specs = || {
        vec![rule(
            "c",
            RuleSpecKind::Context {
                phrases: vec!["cookie".to_owned(), "set-cookie:".to_owned()],
                value_segments: vec![Seg::Run {
                    charset: Charset::Token,
                    min: 4,
                    max: None,
                    maximal: true,
                    capture: false,
                }],
                sep_chars: ": ".to_owned(),
                max_sep_bytes: 2,
                case_insensitive: false,
                left: Boundary::Word,
                right: Boundary::Word,
                target: RedactTarget::Full,
            },
        )]
    };
    assert_eq!(
        CompiledRedactor::compile(context_specs(), None, None)
            .expect("compiles")
            .scrub(context_text)
            .expect("no budget set"),
        "***"
    );
    check_one(context_text, context_specs());
}

/// The punctuation-delimited bare-Bearer widening, pinned through the
/// compiled engine: both bare lanes mask the credential behind every newly
/// admitted delimiter (a phrase-closing `:`, `!`, `?`, `#`, `&`, `|`, and
/// the literal `\n`/`\r`/`\t` spellings), framed or padded, and `log:all`
/// layers the query pass on top of the bare lane in the query shape. Each
/// fixed cell asserts the exact masked output, the reported spans
/// (codepoint-aligned, including behind a non-ASCII prefix), that a masked
/// output which does not legitimately re-match never re-fires, and the
/// text-wise fixed-point contract.
fn check_bare_bearer_punctuation() {
    // One expected output per shape: the two bare lanes agree on all of
    // them, while `log:all`'s query pass re-masks the surviving `Bearer`
    // keyword in the query shape.
    let bare_shapes = [
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer ***: token expired",
        ),
        ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
        ("Bearer abc123secret#", "Bearer ***#"),
        ("Bearer abc123secret?", "Bearer ***?"),
        ("Bearer abc123secret|", "Bearer ***|"),
        ("Bearer abc123secret&next=1", "Bearer ***&next=1"),
        ("Bearer abc123secret:", "Bearer ***:"),
        ("Bearer abc123secret:\t", "Bearer ***:\t"),
        ("Bearer abc123secret:\\n", "Bearer ***:\\n"),
        ("Bearer abc123secret\\r", "Bearer ***\\r"),
        ("Bearer abc123secret\\t", "Bearer ***\\t"),
        ("Bearer YWJjMTIz==:", "Bearer ***:"),
        ("Bearer YWJjMTIz==!", "Bearer ***!"),
        (r#"\"Bearer abc123secret\"!"#, r#"\"Bearer ***\"!"#),
        ("'Bearer abc123secret'#frag", "'Bearer ***'#frag"),
        (
            r#"{"msg": "retry with Bearer abc123secret!"}"#,
            r#"{"msg": "retry with Bearer ***!"}"#,
        ),
        // A multi-byte prefix pins the span unit: the reported coordinates
        // are codepoints. Rebuilding the expected mask from those coordinates
        // catches a byte-unit or off-by-one report even when it stays in bounds.
        (
            "héllo retry with Bearer abc123secret!",
            "héllo retry with Bearer ***!",
        ),
    ];
    for builtin in ["log:bare_bearer", "log:bare_bearer_strict"] {
        let spec = rule(
            "log",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
            },
        );
        let redactor = CompiledRedactor::compile(vec![spec], None, None).expect("compiles");
        for (text, out) in bare_shapes {
            assert_masked_reported(&redactor, builtin, text, out);
        }
    }
    let all_shapes = [
        (
            "upstream said Bearer abc123secret: token expired",
            "upstream said Bearer ***: token expired",
        ),
        ("retry with Bearer abc123secret!", "retry with Bearer ***!"),
        ("Bearer abc123secret#", "Bearer ***#"),
    ];
    let spec = rule(
        "log",
        RuleSpecKind::Builtin {
            builtin: BuiltinRule::parse("log:all").expect("a known builtin"),
        },
    );
    let redactor = CompiledRedactor::compile(vec![spec], None, None).expect("compiles");
    for (text, out) in &all_shapes {
        assert_masked_reported(&redactor, "log:all", text, out);
    }
    // The masked query shape rides the idempotence lane's accepted re-match:
    // `log:all`'s query lane re-matches the already-masked `***` value (the
    // same accepted re-match the widest userinfo mode makes) and splices back
    // to the same text, which `scrub` normalizes to the borrow, so the
    // masked output legitimately reports a span again and the contract here
    // is the exact output, the codepoint-aligned report, and that text-wise
    // fixed point, not the empty-rescan leg.
    let (query_text, query_out) = (
        "callback url=https://api.test/cb?auth=Bearer abc123secret&",
        "callback url=https://api.test/cb?auth=*** ***&",
    );
    let report = redactor.scrub_report(query_text).expect("no budget set");
    assert_eq!(
        report.text, query_out,
        "the report's text is not the scrub's: builtin=log:all text={query_text:?}"
    );
    let spans = redactor
        .find_spans(query_text, true)
        .expect("no budget set");
    assert_eq!(
        report.spans, spans,
        "the report's spans are not find_spans': text={query_text:?}"
    );
    check_spans(query_text, &report.spans, true);
    assert!(
        matches!(
            redactor.scrub(query_out).expect("no budget set"),
            Cow::Borrowed(fixed) if fixed == query_out
        ),
        "the masked query shape was not a text fixed point: out={query_out:?}"
    );
}

/// Assert `redactor` masked `text` into `out` with a report whose spans
/// rebuild that output, nothing left to match on a second round, and a fixed
/// point afterwards.
fn assert_masked_reported(redactor: &CompiledRedactor, builtin: &str, text: &str, out: &str) {
    let report = redactor.scrub_report(text).expect("no budget set");
    assert_eq!(
        report.text, out,
        "the report's text is not the scrub's: builtin={builtin} text={text:?}"
    );
    assert!(
        !report.spans.is_empty(),
        "a masked credential reported no spans: builtin={builtin} text={text:?}"
    );
    let spans = redactor.find_spans(text, true).expect("no budget set");
    assert_eq!(
        report.spans, spans,
        "the report's spans are not find_spans': builtin={builtin} text={text:?}"
    );
    let span_bytes = check_spans(text, &report.spans, true);
    let mut rebuilt = String::with_capacity(out.len());
    let mut cursor = 0usize;
    for (start, end) in span_bytes {
        rebuilt.push_str(&text[cursor..start]);
        rebuilt.push_str("***");
        cursor = end;
    }
    rebuilt.push_str(&text[cursor..]);
    assert_eq!(
        rebuilt, out,
        "the reported spans do not rebuild the masked output: builtin={builtin} text={text:?}"
    );
    assert!(
        redactor
            .find_spans(out, true)
            .expect("no budget set")
            .is_empty(),
        "the masked output re-fired on its own text: builtin={builtin} out={out:?}"
    );
    assert!(
        matches!(
            redactor.scrub(out).expect("no budget set"),
            Cow::Borrowed(fixed) if fixed == out
        ),
        "the masked output was not a fixed point: builtin={builtin} out={out:?}"
    );
}

/// The compiled api-key header lane masks bare list elements across RFC 9110
/// comma-OWS separators until a terminator and keeps the whitespace-delimited
/// logfmt field behind the list, both alone and in the published `log:all`
/// preset; allowlisted prefix lists still mask non-exempt later elements while
/// whole-list exact exemptions stay atomic, and masked output never re-fires.
fn check_api_key_list_boundaries() {
    let secret = "sk-live-9f8e7d6c5b4a";
    let aws_secret = "AKIAIOSFODNN7EXAMPLE";
    for builtin in ["log:api_key_headers", "log:all"] {
        let spec = rule(
            "keys",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
            },
        );
        let redactor = CompiledRedactor::compile(vec![spec], None, None).expect("compiles");
        for text in [
            // An ordinary bare list: elements mask, the trailing field stays.
            format!("x-api-key: k1, {secret}, {secret} request_id=abc"),
            // Empty elements and an already-redacted prefix stay; the
            // unredacted element masks.
            format!("x-api-key: ***, , {secret} request_id=abc"),
            // A compact second comma keeps the list inside one span.
            format!("x-api-key: k1,, {secret} request_id=abc"),
            // A padding-shaped element is credential material, not a field.
            format!("x-api-key: k1, YWJjZGVm==, {secret} request_id=abc"),
            // The `=` frame stops its value at `&`, and the list continues.
            format!("x_api_key={secret}, {secret}&next=1 request_id=abc"),
        ] {
            let out = redactor.scrub(&text).expect("no budget set").into_owned();
            assert!(
                !out.contains(secret),
                "a list element survived the compiled scrub: builtin={builtin} text={text:?} out={out:?}"
            );
            assert!(
                out.contains("request_id=abc"),
                "the compiled list scrub consumed the trailing logfmt field: builtin={builtin} text={text:?} out={out:?}"
            );
            assert_masked_reported(&redactor, builtin, &text, &out);
        }

        // Planted allowlist checks: prefix allowlists split bare lists so a
        // later secret still masks while prefix/exact-exempt elements stay,
        // and a whole-list exact exemption stays atomic (while `log:all` still
        // masks an embedded high-precision secret token inside it).
        let mut mixed_spec = rule(
            "keys",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
            },
        );
        mixed_spec.allow_prefixes = vec!["public-".to_owned()];
        mixed_spec.allow_exact = vec!["also-ok".to_owned()];
        let mixed = CompiledRedactor::compile(vec![mixed_spec], None, None).expect("compiles");
        let mixed_text = format!("x-api-key: public-abc, also-ok, {secret} request_id=abc");
        let mixed_out = mixed
            .scrub(&mixed_text)
            .expect("no budget set")
            .into_owned();
        assert!(
            !mixed_out.contains(secret),
            "a non-exempt element survived a prefix allowlist: builtin={builtin} out={mixed_out:?}"
        );
        assert!(
            mixed_out.contains("public-abc")
                && mixed_out.contains("also-ok")
                && mixed_out.contains("request_id=abc"),
            "an exempt element or trailing field was lost: builtin={builtin} out={mixed_out:?}"
        );
        let mixed_report = mixed.scrub_report(&mixed_text).expect("no budget set");
        assert_eq!(mixed_report.text, mixed_out);
        assert_eq!(mixed_report.spans.len(), 1);
        assert!(
            matches!(
                mixed.scrub(&mixed_out).expect("no budget set"),
                Cow::Borrowed(_)
            ),
            "the allowlisted list output was not a fixed point: builtin={builtin} out={mixed_out:?}"
        );

        let mut exact_spec = rule(
            "keys",
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
            },
        );
        exact_spec.allow_prefixes = vec!["public-".to_owned()];
        exact_spec.allow_exact = vec![
            format!("public-abc, {secret}"),
            format!("public-abc, {aws_secret}"),
        ];
        let exact = CompiledRedactor::compile(vec![exact_spec], None, None).expect("compiles");
        let atomic_text = format!("x-api-key: public-abc, {secret} request_id=abc");
        assert!(
            matches!(exact.scrub(&atomic_text).expect("no budget set"), Cow::Borrowed(s) if s == atomic_text),
            "whole-list allow_exact did not stay atomic: builtin={builtin}"
        );
        assert!(
            exact
                .scrub_report(&atomic_text)
                .expect("no budget set")
                .spans
                .is_empty()
        );
        let nested_secret_text = format!("x-api-key: public-abc, {aws_secret} request_id=abc");
        let nested_out = exact
            .scrub(&nested_secret_text)
            .expect("no budget set")
            .into_owned();
        if builtin == "log:all" {
            assert!(
                !nested_out.contains(aws_secret)
                    && nested_out.contains("public-abc")
                    && nested_out.contains("request_id=abc"),
                "log:all failed to mask a nested secret token: out={nested_out:?}"
            );
            assert_eq!(
                exact
                    .scrub_report(&nested_secret_text)
                    .expect("no budget set")
                    .text,
                nested_out
            );
            assert!(
                matches!(
                    exact.scrub(&nested_out).expect("no budget set"),
                    Cow::Borrowed(_)
                ),
                "log:all nested-secret output was not a fixed point: out={nested_out:?}"
            );
        } else {
            assert_eq!(nested_out, nested_secret_text);
        }
    }
}

/// The compiled auth-header lanes mask unknown-scheme credentials across the
/// fail-closed shapes (padded `token68`, a single unquoted parameter, a
/// comma-OWS list, a direct-comma `#auth-param` transition, quote- and
/// closer-led values), keep the logfmt field behind a credential, and report
/// spans that agree with its scrubbed text and are fixed after one round. A
/// strict prefix-exempt bare list splits so later elements still mask, while
/// `allow_exact`, `#auth-param` lists, and quoted values follow the compiled
/// strict/companion fallback contract.
fn check_auth_header_list_boundaries() {
    let secret = "sk-live-9f8e7d6c5b4a";
    for builtin in [
        "log:auth_headers",
        "log:auth_headers_extended",
        "log:default",
        "log:auth_headers_strict",
        "log:all",
    ] {
        let non_strict = matches!(
            builtin,
            "log:auth_headers" | "log:auth_headers_extended" | "log:default"
        );
        let compile = |allow_prefixes: Vec<String>, allow_exact: Vec<String>| {
            let mut spec = rule(
                "auth",
                RuleSpecKind::Builtin {
                    builtin: BuiltinRule::parse(builtin).expect("a known builtin"),
                },
            );
            spec.allow_prefixes = allow_prefixes;
            spec.allow_exact = allow_exact;
            CompiledRedactor::compile(vec![spec], None, None).expect("compiles")
        };
        let redactor = compile(Vec::new(), Vec::new());

        for text in [
            format!("Authorization: CustomScheme {secret}=="),
            format!("Authorization: CustomScheme dXNlcjpwYXNz{secret}=="),
            format!("Authorization: CustomScheme token={secret}"),
            format!("Authorization: CustomScheme k1, {secret}"),
            format!("Authorization: CustomScheme k1, token={secret}"),
            format!("Authorization: CustomScheme k1, k2=v2, {secret}"),
            format!("Authorization: CustomScheme k1, k2=v2, {secret} request_id=abc"),
            format!("Authorization: CustomScheme k2=v2, {secret} request_id=abc"),
            format!("Authorization: CustomScheme k1, k2=v2, {secret}== request_id=abc"),
            format!("Authorization: CustomScheme k2=v2, {secret}== request_id=abc"),
            format!("Authorization: CustomScheme k2=v2, {secret}= request_id=abc"),
            format!("Authorization: CustomScheme id=1, k2, \"{secret}\""),
            format!("Authorization: CustomScheme id=1, [a, \"{secret}\"]"),
            format!("Authorization: CustomScheme id=1, k2; {secret}"),
            format!("Authorization: CustomScheme \"{secret}\""),
            format!("Authorization: CustomScheme ){secret}"),
            format!("Authorization: CustomScheme \"a\"{secret}"),
        ] {
            let out = redactor.scrub(&text).expect("no budget set").into_owned();
            assert!(
                !out.contains(secret),
                "an unknown-scheme credential survived the compiled scrub: builtin={builtin} text={text:?} out={out:?}"
            );
            assert_masked_reported(&redactor, builtin, &text, &out);
        }

        // Every unknown-scheme shape stops at the whitespace-delimited logfmt
        // field behind it, so the rest of the record is not masked with the
        // credential.
        for text in [
            format!("Authorization: CustomScheme {secret}== request_id=abc"),
            format!("Authorization: CustomScheme token={secret} request_id=abc"),
            format!("Authorization: CustomScheme k1, {secret} request_id=abc"),
            format!("Authorization: CustomScheme k1, k2, {secret} request_id=abc"),
            format!("Authorization: CustomScheme k1, k2={secret} request_id=abc"),
            format!("Authorization: CustomScheme k2=v2, k3={secret} request_id=abc"),
            format!("Authorization: CustomScheme \"{secret}\" request_id=abc"),
            format!("Authorization: CustomScheme ){secret} request_id=abc"),
            format!("Authorization: CustomScheme \"a\"{secret} request_id=abc"),
        ] {
            let out = redactor.scrub(&text).expect("no budget set").into_owned();
            assert!(
                !out.contains(secret),
                "an unknown-scheme credential survived the compiled scrub: builtin={builtin} text={text:?} out={out:?}"
            );
            assert!(
                out.contains("request_id=abc"),
                "the compiled scrub consumed the trailing logfmt field: builtin={builtin} text={text:?} out={out:?}"
            );
            assert_masked_reported(&redactor, builtin, &text, &out);
        }

        // The preserved leading-`***` shapes stay outside the non-strict
        // unknown-scheme grammar by design. Pin their intended unchanged
        // output and fixed point in non-strict lanes; the strict lanes still
        // mask their credential.
        let preserved_prefix_padded = format!("Authorization: *** {secret}==");
        let preserved_prefix_list_field = format!("Authorization: ***, , {secret} request_id=abc");
        for text in [&preserved_prefix_padded, &preserved_prefix_list_field] {
            let out = redactor.scrub(text).expect("no budget set").into_owned();
            if non_strict {
                assert_eq!(
                    out,
                    text.as_str(),
                    "a preserved-prefix shape changed in a non-strict lane: builtin={builtin} text={text:?}"
                );
                assert!(
                    matches!(
                        redactor.scrub(&out).expect("no budget set"),
                        Cow::Borrowed(s) if s == text.as_str()
                    ),
                    "the unchanged non-strict output was not a fixed point: builtin={builtin} text={text:?}"
                );
                assert!(
                    redactor
                        .find_spans(text, true)
                        .expect("no budget set")
                        .is_empty(),
                    "a preserved-prefix shape reported spans: builtin={builtin} text={text:?}"
                );
            } else {
                assert!(
                    !out.contains(secret),
                    "a strict lane left a preserved-prefix credential: builtin={builtin} text={text:?} out={out:?}"
                );
                assert_masked_reported(&redactor, builtin, text, &out);
                if text == &preserved_prefix_list_field {
                    assert!(
                        out.contains("request_id=abc"),
                        "the strict preserved-prefix scrub consumed the trailing logfmt field: builtin={builtin} text={text:?} out={out:?}"
                    );
                }
            }
        }
        if non_strict {
            // Non-strict auth allowlist composition is covered by the existing
            // Rust, Python, and JS allowlist suites; the split and atomic-list
            // assertions below apply to strict-owned spans.
            continue;
        }

        // A prefix allowlist that matches the leading element splits the bare
        // list so the non-exempt element behind it still masks.
        let prefix = compile(vec!["CustomScheme public-".to_owned()], Vec::new());
        let split_text = format!("Authorization: CustomScheme public-a, {secret} request_id=abc");
        let split_out = prefix
            .scrub(&split_text)
            .expect("no budget set")
            .into_owned();
        assert!(
            !split_out.contains(secret),
            "a non-exempt list element survived a prefix allowlist: builtin={builtin} out={split_out:?}"
        );
        assert!(
            split_out.contains("CustomScheme public-a") && split_out.contains("request_id=abc"),
            "an exempt element or trailing field was lost: builtin={builtin} out={split_out:?}"
        );
        assert_masked_reported(&prefix, builtin, &split_text, &split_out);

        // A whole-list exact exemption and a `#auth-param` list are one
        // structured credential: the prefix allowlist never takes them apart.
        let exact = compile(Vec::new(), vec![format!("CustomScheme public-a, {secret}")]);
        let exact_text = format!("Authorization: CustomScheme public-a, {secret}");
        let param_text = "Authorization: CustomScheme public-a=1, private-b=2";
        for (text, atomic) in [(exact_text.as_str(), &exact), (param_text, &prefix)] {
            let expected = if builtin == "log:all" {
                "Authorization: CustomScheme ***"
            } else {
                text
            };
            assert_eq!(
                atomic.scrub(text).expect("no budget set"),
                expected,
                "structured credential output changed: builtin={builtin} text={text:?}"
            );
            assert_eq!(
                atomic
                    .find_spans(text, true)
                    .expect("no budget set")
                    .is_empty(),
                builtin != "log:all",
                "structured credential spans disagree with output: builtin={builtin} text={text:?}"
            );
        }

        // A quoted value is not an element list either, even when the
        // allowlisted prefix reaches through the opening quote.
        let quoted = compile(vec!["CustomScheme \"public-".to_owned()], Vec::new());
        let quoted_text = "Authorization: CustomScheme \"public-a, private-b\"";
        let quoted_expected = if builtin == "log:all" {
            "Authorization: CustomScheme ***"
        } else {
            quoted_text
        };
        assert_eq!(
            quoted.scrub(quoted_text).expect("no budget set"),
            quoted_expected,
            "quoted credential output changed: builtin={builtin}"
        );
        assert_eq!(
            quoted
                .find_spans(quoted_text, true)
                .expect("no budget set")
                .is_empty(),
            builtin != "log:all",
            "quoted credential spans disagree with output: builtin={builtin}"
        );
    }
}

/// A fuzzer-derived alphanumeric secret payload. The fixed prefix keeps the
/// payload valid for every credential value grammar even on an empty input.
fn planted_secret(data: &[u8]) -> String {
    let mut secret = String::from("s3cret");
    secret.extend(
        data.iter()
            .filter(|byte| byte.is_ascii_alphanumeric())
            .take(24)
            .map(|byte| char::from(*byte)),
    );
    secret
}

/// Assert `redactor` removes `secret` from `text`, keeps `anchor` in the
/// output when one is required, reports spans consistent with its scrubbed
/// text, and settles at a fixed point after one call.
fn assert_scrubbed(
    redactor: &CompiledRedactor,
    name: &str,
    text: &str,
    anchor: Option<&str>,
    secret: &str,
    disjoint: bool,
) {
    let out = redactor.scrub(text).expect("no budget set").into_owned();
    assert!(
        !out.contains(secret),
        "credential value survived the compiled scrub: case={name} text={text:?} out={out:?}"
    );
    if let Some(anchor) = anchor {
        assert!(
            out.contains(anchor),
            "owner anchor was overwritten: case={name} anchor={anchor:?} text={text:?} out={out:?}"
        );
    }
    let report = redactor.scrub_report(text).expect("no budget set");
    assert_eq!(
        report.text, out,
        "the report's text is not scrub's: case={name} text={text:?}"
    );
    let spans = redactor.find_spans(text, true).expect("no budget set");
    assert_eq!(
        report.spans, spans,
        "the report's spans are not find_spans': case={name} text={text:?}"
    );
    assert!(
        !spans.is_empty(),
        "a scrubbed credential reported no spans: case={name} text={text:?}"
    );
    check_spans(text, &spans, disjoint);
    assert!(
        matches!(
            redactor.scrub(&out).expect("no budget set"),
            Cow::Borrowed(fixed) if fixed == out.as_str()
        ),
        "the scrubbed output was not a fixed point: case={name} out={out:?}"
    );
}

/// The owner-anchor delegation invariant across the published log presets and
/// separately composed same-stage and multi-stage builtins: a planted
/// credential payload never survives, the active owner anchor stays, the scrub
/// report and span list agree with the scrub, and the output is a one-call
/// fixed point.
fn check_anchor_delegation(secret: &str) {
    let build = |name: &str, spec: &str| {
        rule(
            name,
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(spec).expect("a known builtin spec"),
            },
        )
    };
    let compile = |specs: Vec<RuleSpec>| {
        CompiledRedactor::compile(specs, None, None).expect("the planted spec compiles")
    };
    let pem_body = format!("pem{secret}");
    let pem_block = format!("-----BEGIN PRIVATE KEY-----\n{pem_body}\n-----END PRIVATE KEY-----");

    let all = compile(vec![build("all", "log:all")]);
    for (text, anchor) in [
        (
            format!("Authorization: Bearer x-api-key: {secret}"),
            "x-api-key:",
        ),
        (
            format!("Authorization: Bearer Cookie: sid={secret}"),
            "Cookie:",
        ),
        (
            format!("Authorization: DPoP access_token: {secret}"),
            "access_token:",
        ),
        (
            format!("Authorization: proxy_authorization : {secret}"),
            "proxy_authorization :",
        ),
    ] {
        assert_scrubbed(&all, "log:all", &text, Some(anchor), secret, true);
    }
    assert_scrubbed(
        &all,
        "log:all",
        &format!("Authorization: Bearer {pem_block}"),
        None,
        &pem_body,
        true,
    );

    let default = compile(vec![build("default", "log:default")]);
    for (text, anchor) in [
        (
            format!("Authorization: Bearer Cookie: sid={secret}"),
            "Cookie:",
        ),
        (
            format!("Authorization: Bearer access_token : {secret}"),
            "access_token :",
        ),
    ] {
        assert_scrubbed(&default, "log:default", &text, Some(anchor), secret, true);
    }
    for text in [
        format!("Authorization: Bearer x-api-key:{secret}"),
        format!("Authorization: Bearer x-api-key={secret}"),
        format!("Authorization: Bearer Authorization={secret}"),
    ] {
        assert_scrubbed(&default, "log:default", &text, None, secret, true);
    }
    assert_scrubbed(
        &default,
        "log:default",
        &format!("Authorization: Bearer {pem_block}"),
        None,
        &pem_body,
        true,
    );

    let companion_shapes = [
        (
            "log:cookie_headers",
            format!("Authorization: Bearer Cookie: sid={secret}"),
            Some("Cookie:"),
            secret,
        ),
        (
            "log:api_key_headers",
            format!("Authorization: Bearer x-api-key: {secret}"),
            Some("x-api-key:"),
            secret,
        ),
        (
            "log:oauth_tokens",
            format!("Authorization: Bearer access_token : {secret}"),
            Some("access_token :"),
            secret,
        ),
        (
            "log:secret_tokens",
            format!("Authorization: Bearer {pem_block}"),
            None,
            pem_body.as_str(),
        ),
    ];
    for (spec, text, anchor, wanted_secret) in companion_shapes {
        let same_stage = compile(vec![
            build("auth", "log:auth_headers"),
            build("owner", spec),
        ]);
        assert_scrubbed(
            &same_stage,
            &format!("same-stage {spec}"),
            &text,
            anchor,
            wanted_secret,
            true,
        );

        let multi_stage = compile(vec![
            RuleSpec {
                stage: 0,
                ..build("auth", "log:auth_headers")
            },
            RuleSpec {
                stage: 1,
                ..build("owner", spec)
            },
        ]);
        assert_scrubbed(
            &multi_stage,
            &format!("multi-stage {spec}"),
            &text,
            anchor,
            wanted_secret,
            false,
        );
    }

    // A mid-value PEM header stays intact so secret tokens redact the body,
    // and a bounded two-round redactor converges the single-pass `***/***`
    // value into a fixed point.
    let mid_value_pem = format!("Authorization: Bearer tok/{pem_block}");
    let compile_converged = |specs: Vec<RuleSpec>| {
        let mut options = CompiledRedactorOptions::default();
        options.max_rounds = 2;
        CompiledRedactor::compile_with_options(specs, options).expect("the planted spec compiles")
    };
    let all_converged = compile_converged(vec![build("all", "log:all")]);
    let default_converged = compile_converged(vec![build("default", "log:default")]);
    for (redactor, name) in [
        (&all_converged, "log:all"),
        (&default_converged, "log:default"),
    ] {
        assert_scrubbed(redactor, name, &mid_value_pem, None, &pem_body, false);
    }
    for (name, specs) in [
        (
            "same-stage log:secret_tokens",
            vec![
                build("auth", "log:auth_headers"),
                build("owner", "log:secret_tokens"),
            ],
        ),
        (
            "multi-stage log:secret_tokens",
            vec![
                RuleSpec {
                    stage: 0,
                    ..build("auth", "log:auth_headers")
                },
                RuleSpec {
                    stage: 1,
                    ..build("owner", "log:secret_tokens")
                },
            ],
        ),
    ] {
        let redactor = compile_converged(specs);
        assert_scrubbed(&redactor, name, &mid_value_pem, None, &pem_body, false);
    }
}

/// The assembled pipeline: one literal rule beside all seven namespace presets
/// in a single compiled redactor, over text carrying a shape from every family.
/// The generated pairs exercise the kinds one at a time; this cell runs the
/// fused log lanes, the preset selections, and the literal scanner together
/// through every scan entry point [`check_one`] covers.
fn check_combined_presets() {
    let mut specs = vec![rule(
        "tenant",
        RuleSpecKind::Literals {
            literals: vec!["tenant-secret".to_owned(), "secret-01".to_owned()],
            case_insensitive: false,
            left: Boundary::None,
            right: Boundary::None,
        },
    )];
    for (index, preset) in BuiltinRule::PRESET_SPECS.iter().enumerate() {
        specs.push(rule(
            &format!("preset{index}"),
            RuleSpecKind::Builtin {
                builtin: BuiltinRule::parse(preset).expect("a listed preset parses"),
            },
        ));
    }
    check_one(
        "tenant-secret-01 Bearer status-secret \
         commit 0123456789abcdef0123456789abcdef01234567 \
         mail a@b.co card 4111111111111111",
        specs,
    );
}

/// `CompiledKeyMatcher` under fuzzed option combinations: every registered key
/// matches itself, `exact_keys` take precedence over `keys`, any returned key
/// is a registered spelling, and with both segmentation flags off (and the
/// default ASCII fold) `compile` agrees with `compile_with_options`. Both
/// `case_fold` alphabets ride the options; `case_fold: Unicode` with
/// `case_insensitive: false` is the one combination the engine refuses.
fn check_key_matcher(case: &KeyMatcherCase) {
    let case_fold = if case.unicode_case_fold {
        KeyCaseFold::Unicode
    } else {
        KeyCaseFold::Ascii
    };
    let base = seed(&case.key_seed, "password").to_owned();
    // A registered spelling for every segmentation the flags can open up: a
    // plain entry, a > 128-byte two-segment entry (the heap scratch path), a
    // camelCase spelling, and a non-ASCII entry (case folding must leave the
    // bytes alone). An oversized fuzz seed may legally take the refusal lane
    // through the spec budget; the derived long entries still exercise the
    // heap scratch path whenever the spec compiles.
    let keys = vec![
        base.clone(),
        format!("{}_{}", base, "x".repeat(160)),
        format!("{}Key", capitalize_first(&base)),
        format!("{}\u{e9}", base),
    ];
    let exact_keys = vec![seed(&case.exact_seed, "allowed").to_owned()];
    let mode = match case.mode % 3 {
        0 => KeyMode::Exact,
        1 => KeyMode::Segment,
        _ => KeyMode::Substring,
    };
    // An empty alphabet is legal in exact and substring modes and in camel-only
    // segment matching, so it stays fuzzed there. Only `separator_equivalence`
    // (which folds every separator into its first byte) and plain segment
    // matching refuse one, and that refusal would skip every matching assertion
    // below.
    let requires_a_separator =
        case.separator_equivalence || (mode == KeyMode::Segment && !case.split_camel_case);
    let separators = ascii_separators(&case.separator_seed, requires_a_separator);
    let mut options = KeyMatcherOptions::default();
    options.mode = mode;
    options.separators = separators.clone();
    options.case_insensitive = case.case_insensitive;
    options.case_fold = case_fold;
    options.split_camel_case = case.split_camel_case;
    options.separator_equivalence = case.separator_equivalence;

    // The queries cover the shapes each feature claims to handle: the
    // registered spellings themselves (including exact_keys), case-swapped and
    // separator-swapped variants, camelCase framings, doubled separators, a
    // > 128-byte query, and non-ASCII ones — representative scalars simple
    // folding moves (`ſ`, `K`, `İ`, `ı`, `Ⱥ`, `Ⱦ`, `ß`, `ẞ`) or leaves alone (`ﬁ`),
    // alone and mixed into one key. Panic-freedom is the target's base
    // contract: any panic below fails the run.
    let capitalized = capitalize_first(&base);
    let foldable = "\u{17f}\u{212a}\u{130}\u{131}\u{23a}\u{23e}\u{df}\u{1e9e}\u{fb01}";
    let mut queries = vec![
        case.query_seed.clone(),
        String::new(),
        base.clone(),
        base.to_ascii_uppercase(),
        base.to_ascii_lowercase(),
        format!("x.{base}.v1"),
        format!("x-{base}-v1"),
        format!("x_{base}_v1"),
        format!("user{capitalized}Key"),
        format!("{capitalized}Key"),
        format!("{base}__{base}"),
        format!("{}\u{e9}", base),
        format!("{base}_{}", "y".repeat(160)),
        foldable.to_owned(),
        format!("{base}.{foldable}"),
        format!("\u{23a}{base}\u{212a}"),
    ];
    queries.extend(foldable.chars().map(|fold| format!("{base}{fold}")));
    if let Some(exact) = exact_keys.first() {
        queries.push(exact.clone());
        queries.push(exact.to_ascii_uppercase());
    }

    let compiled =
        CompiledKeyMatcher::compile_with_options(keys.clone(), exact_keys.clone(), options.clone());

    // The unsanitized alphabet reaches the validators on every iteration,
    // including when another option makes the matching lane refuse. A non-ASCII
    // alphabet, or an empty one where the configuration requires a separator,
    // is a legal refusal with a non-empty message.
    let mut raw_options = options.clone();
    raw_options.separators = case.separator_seed.clone();
    if let Err(err) =
        CompiledKeyMatcher::compile_with_options(keys.clone(), exact_keys.clone(), raw_options)
    {
        assert!(
            !err.message().is_empty(),
            "a raw-separator compile refusal carried an empty message"
        );
    }

    // With both segmentations off, `compile` is the same constructor spelled
    // through its wrapper: identical matches, and identical accept/refuse
    // outcomes even when no matcher is available for the query assertions.
    // `compile` pins the ASCII fold, so the fuzzed `case_fold: Unicode` lane
    // is outside its contract by design.
    if !case.split_camel_case && !case.separator_equivalence && case_fold == KeyCaseFold::Ascii {
        let plain = CompiledKeyMatcher::compile(
            keys.clone(),
            exact_keys.clone(),
            mode,
            separators.clone(),
            case.case_insensitive,
        );
        assert_eq!(
            compiled.is_ok(),
            plain.is_ok(),
            "compile and compile_with_options disagree on whether the spec compiles"
        );
        if let (Ok(compiled), Ok(plain)) = (&compiled, &plain) {
            for key in &queries {
                assert_eq!(
                    plain.matching_key(key),
                    compiled.matching_key(key),
                    "compile and compile_with_options disagree on {key:?}"
                );
            }
        }
    }

    let compiled = match compiled {
        Ok(matcher) => matcher,
        Err(err) => {
            // A refusal must carry a message; a compile that only panics is
            // the failure this target exists to catch.
            assert!(
                !err.message().is_empty(),
                "a key matcher compile refusal carried an empty message"
            );
            // The one refusal the option combination itself implies.
            if case_fold == KeyCaseFold::Unicode && !case.case_insensitive {
                assert!(
                    err.message().contains("case_insensitive"),
                    "a Unicode fold without case insensitivity was refused for another reason: {}",
                    err.message()
                );
            }
            return;
        }
    };
    assert!(
        !(case_fold == KeyCaseFold::Unicode && !case.case_insensitive),
        "case_fold: Unicode without case insensitivity must be refused"
    );
    assert_eq!(
        compiled.len(),
        keys.len() + exact_keys.len(),
        "the registered key count is every registration, duplicates included"
    );
    assert!(!compiled.is_empty(), "a compiled matcher registered keys");
    for registered in keys.iter().chain(exact_keys.iter()) {
        let matched = compiled.matching_key(registered);
        assert!(
            compiled.is_sensitive(registered),
            "registered key {registered:?} was not marked sensitive"
        );
        let pattern =
            matched.unwrap_or_else(|| panic!("registered key {registered:?} did not match itself"));
        assert!(
            keys.iter().chain(exact_keys.iter()).any(|r| r == pattern),
            "self-query on {registered:?} returned {pattern:?}, which is not a registered spelling"
        );
    }
    for exact in &exact_keys {
        let pattern = compiled
            .matching_key(exact)
            .unwrap_or_else(|| panic!("registered exact key {exact:?} did not match itself"));
        assert!(
            exact_keys.iter().any(|r| r == pattern),
            "exact key {exact:?} resolved to {pattern:?}, outside exact_keys"
        );
    }
    for key in &queries {
        let matched = compiled.matching_key(key);
        assert_eq!(
            compiled.is_sensitive(key),
            matched.is_some(),
            "is_sensitive and matching_key disagree on {key:?}"
        );
        if let Some(pattern) = matched {
            assert!(
                keys.iter().chain(exact_keys.iter()).any(|r| r == pattern),
                "matching_key returned {pattern:?}, which is not a registered spelling"
            );
        }
    }
}

/// A usable separator alphabet from the fuzzer's seed. Arbitrary `String`s mix
/// in non-ASCII characters freely and the engine refuses a non-ASCII alphabet,
/// and a refused compile would skip every matching assertion in
/// [`check_key_matcher`]; the raw form still reaches the validators through
/// that function's refusal lane. `requires_a_separator` names the
/// configurations that refuse an empty alphabet, and only those fall back to
/// the documented default.
fn ascii_separators(raw: &str, requires_a_separator: bool) -> String {
    let cleaned: String = raw.chars().filter(char::is_ascii_graphic).collect();
    if cleaned.is_empty() && requires_a_separator {
        "._-".to_owned()
    } else {
        cleaned
    }
}

/// The first character ASCII-uppercased; non-ASCII and empty inputs pass through.
fn capitalize_first(text: &str) -> String {
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_ascii_uppercase().to_string() + chars.as_str(),
        None => String::new(),
    }
}

/// The key matcher's fuzzed spec: the seeds compile into registered keys,
/// exact keys, and a separator alphabet, and the flags ride raw. The separator
/// seed is deliberately unsanitized here — one lane sanitizes it so the
/// matching assertions stay reachable, and another feeds it raw so an empty or
/// non-ASCII alphabet reaches the validators as the legal refusal it is.
#[derive(Debug, Arbitrary)]
struct KeyMatcherCase {
    /// Seeds the registered pattern keys.
    key_seed: String,
    /// Seeds the registered exact keys.
    exact_seed: String,
    /// Seeds the separator alphabet.
    separator_seed: String,
    /// Picks the match mode.
    mode: u8,
    case_insensitive: bool,
    /// Whether the registered keys fold by Unicode simple case folding.
    unicode_case_fold: bool,
    split_camel_case: bool,
    separator_equivalence: bool,
    /// Seeds the query strings.
    query_seed: String,
}

#[derive(Debug, Arbitrary)]
struct Case {
    text: String,
    first: RuleCase,
    second: RuleCase,
    keys: KeyMatcherCase,
    /// Picks the round budget `1..=4` the convergence lanes compile with.
    max_rounds: u8,
}

fuzz_target!(|data: &[u8]| {
    // The established fixed cells run unconditionally, before the case decode.
    // A bounded smoke run from an empty corpus feeds libFuzzer's short length
    // ramp, and a generated `Case` needs a much larger input to decode, so a
    // rejected decode must never silently skip the invariants the target exists
    // to assert. The input-independent anchor matrix runs once per process.
    static FOLDED_CELLS: std::sync::Once = std::sync::Once::new();
    FOLDED_CELLS.call_once(|| {
        check_folded_monotonicity_cells();
        check_fold_monotonicity_short_input();
    });
    check_max_spans();
    check_same_value_overlap_resolution();
    check_round_span_budget();
    check_folded_round_lane_independence();
    check_idempotence();
    check_bare_bearer_punctuation();
    check_api_key_list_boundaries();
    check_auth_header_list_boundaries();
    check_anchor_delegation(&planted_secret(data));
    check_combined_presets();
    static FIXED_MATRIX: std::sync::Once = std::sync::Once::new();
    FIXED_MATRIX.call_once(anchor_handoff::check_fixed_matrix);
    if let Ok(case) = anchor_handoff::AnchorCase::arbitrary(&mut Unstructured::new(data)) {
        anchor_handoff::check_anchor_case(&case);
    }
    if let Ok(case) = anchor_handoff::SerializerCase::arbitrary(&mut Unstructured::new(data)) {
        anchor_handoff::check_serializer_case(&case);
    }
    if let Ok(case) = anchor_handoff::BracketMatrixCase::arbitrary(&mut Unstructured::new(data)) {
        anchor_handoff::check_bracket_matrix_case(&case);
    }
    if let Ok(case) = anchor_handoff::QuotedListCase::arbitrary(&mut Unstructured::new(data)) {
        anchor_handoff::check_quoted_list_case(&case);
    }
    if let Ok(case) = anchor_handoff::CookieQuotedCase::arbitrary(&mut Unstructured::new(data)) {
        anchor_handoff::check_cookie_quoted_case(&case);
    }
    if let Ok(case) = anchor_handoff::SerializedArrayCase::arbitrary(&mut Unstructured::new(data)) {
        anchor_handoff::check_serialized_array_case(&case);
    }
    if let Ok(case) = anchor_handoff::UriQueryCase::arbitrary(&mut Unstructured::new(data)) {
        anchor_handoff::check_uri_query_case(&case);
    }
    if let Ok(case) = anchor_handoff::SchemeCorrelationCase::arbitrary(&mut Unstructured::new(data))
    {
        anchor_handoff::check_scheme_correlation_case(&case);
    }
    if let Ok(case) = FoldMonotonicCase::arbitrary(&mut Unstructured::new(data)) {
        check_fold_monotonic_case(&case);
    }

    let Ok(case) = Case::arbitrary_take_rest(Unstructured::new(data)) else {
        return;
    };
    // The plain text, plus one marker-shaped variant built from the spec's own
    // seeds so the fire-dense lane is reached at a meaningful rate. The first
    // kv rule's longer suffix-sharing key gets a direct pair and a pair whose
    // word-glued prefix rejects the longer key in segment mode, leaving the
    // shorter key behind its `-` separator. The two trailing kv shapes plant
    // EMPTY quoted values (escaped-JSON and libpq framings): the kv value
    // grammar must skip them without reporting a span, so the
    // empty-input-slice assertion has a dedicated trigger. The userinfo pair
    // carries both the password and the passwordless spelling, and a
    // token-shaped bare `Bearer` sits beside them, so the opt-in log rules in
    // the generated builtin pool fire inside the span and identity lanes.
    let first_keys = kv_keys(&case.first);
    let first_long_key = &first_keys[1];
    let first_long_shapes = format!("{first_long_key}=secret123 x{first_long_key}=secret123");
    let first_literal_shapes = format!(
        "{} {}-{} {}-{}",
        seed(&case.first.text, "secret123"),
        seed(&case.first.chars, "sk-"),
        seed(&case.first.text, "secret123"),
        seed(&case.second.chars, "sk-"),
        seed(&case.second.text, "secret123"),
    );
    let augmented = format!(
        "{} {} {} {} {} sk-abcdefgh password=secret123 https://user:pass@host/p/a https://token@b/pa Bearer status-secret dob 42 \\\"password\\\": \\\"\\\" password=''",
        case.text,
        seed(&case.first.text, "sk-"),
        seed(&case.second.text, "password"),
        first_long_shapes,
        first_literal_shapes,
    );

    // `RuleSpec` is consumed by compile, so each text gets freshly built specs.
    let max_rounds = 1 + usize::from(case.max_rounds % 4);
    for text in [case.text.as_str(), augmented.as_str()] {
        check_one(text, vec![build(&case.first, 0)]);
        check_one(text, vec![build(&case.second, 1)]);
        check_one(text, vec![build(&case.first, 0), build(&case.second, 1)]);
        check_multi_round(text, || vec![build(&case.first, 0)], max_rounds);
        check_multi_round(
            text,
            || vec![build(&case.first, 0), build(&case.second, 1)],
            max_rounds,
        );
    }

    check_key_matcher(&case.keys);
    check_input_limits(case.text.as_str(), || vec![build(&case.first, 0)]);
});
