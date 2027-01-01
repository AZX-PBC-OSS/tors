use super::resolve::TEMPLATE_RENDERED_BYTES;
use super::segments::{DelimitedSlot, IndexBuf, NO_INDEX, run_end};
use super::state::ORDER_RADIX_PASSES;
use super::validators::{fill_suffix_verdicts, valid_ymd};
use super::*;
use crate::pii_impl::PiiRules;
use crate::secret_impl::SecretRules;

mod allowlists;
mod builtins;
mod folded;
mod kv;
mod limits;
mod literals;
mod overlap;
mod replacements;
mod reports;
mod rounds;
mod specs;
mod surrogates;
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

/// The table-only renderless mode: strictly UCD-printable, so a masked
/// lone surrogate drops while an unmasked literal `U+FFFD` stays a breaker.
const RENDERLESS: fold_impl::Mode = fold_impl::Mode::Strip(fold_impl::StripMode::Renderless);

/// A report's codepoint geometry, as `(start, end)` pairs.
pub(super) fn geometry(spans: &[SpanInfo]) -> Vec<(usize, usize)> {
    spans.iter().map(|span| (span.start, span.end)).collect()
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

fn refuses(specs: Vec<RuleSpec>) -> String {
    CompiledRedactor::compile(specs, None, None)
        .err()
        .expect("spec must be refused")
        .message()
        .to_owned()
}
