//! Public redactor vocabulary, limits, and spec schema types.

use crate::key_matcher_impl::KeyCaseFold;
use crate::limit_impl::LimitPolicy;
use crate::pii_impl::{self, PiiRules};
use crate::redactor_error::{RedactorError, Result};
use crate::scrub_impl::{LogRule, RuleSet};
use crate::secret_impl::SecretRules;

use super::validators::Validator;
// Doc-link targets that live outside this module.
#[cfg(doc)]
use super::{CompiledRedactor, MAX_SPEC_BYTES};

/// The `rule` schema's `kind` discriminants, in documentation order.
pub const RULE_KIND_NAMES: &[&str] = &[
    "builtin", "prefix", "segment", "context", "kv", "literals", "url",
];
/// The `segment` schema's `kind` discriminants, in documentation order.
pub const SEGMENT_KIND_NAMES: &[&str] = &["literal", "run", "delimited", "repeat"];
/// The `replace` descriptor's `mode` discriminants, in documentation order.
pub const REPLACE_MODE_NAMES: &[&str] = &["literal", "template", "token", "drop", "mask_capture"];

/// The `Replace.token` domain-separation salt `salt=None` resolves to: a
/// distinct tag from every other tors surface's digest, so a compiled
/// redactor's tokens can never be cross-referenced against `scrub_pii`'s.
pub const REDACTOR_DEFAULT_SALT: &str = "tors/compiled_redactor/v1";

/// The most rules one compiled redactor may carry.
pub const MAX_RULES: usize = 256;
/// The most segments one `segment`/`context` rule may carry.
pub const MAX_SEGMENTS: usize = 16;
/// The most separator bytes one `context` rule's `sep_chars` may carry.
pub const MAX_SEP_BYTES: usize = 32;
/// The most entries one `allow_prefixes`/`allow_exact` list may carry.
pub const MAX_ALLOWLIST: usize = 128;
/// The most items one `Repeat` segment may ask for.
pub const MAX_REPEAT: usize = 16;
/// The most convergence rounds one compiled redactor may be configured with;
/// the same cap the standalone scrubbers' fixed-point chains use.
pub const MAX_ROUNDS: usize = 32;

/// An ASCII byte class a run or part consumes. The named sets are the
/// documented vocabulary; `Custom` is a caller's explicit char set (non-empty
/// ASCII only, so a multi-byte scalar can never be split by a run). A
/// directly constructed `Custom` that violates this is refused when a
/// redactor compiles.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Charset {
    Alnum,
    Alpha,
    Digits,
    Hex,
    UpperAlnum,
    Token,
    TokenDot,
    Base64,
    PathSeg,
    NonWsDelim,
    Custom(String),
}

impl Charset {
    /// The named sets, in documentation order.
    pub const NAMES: [&'static str; 10] = [
        "alnum",
        "alpha",
        "digits",
        "hex",
        "upper_alnum",
        "token",
        "token_dot",
        "base64",
        "path_seg",
        "non_ws_delim",
    ];

    /// The set one of [`Self::NAMES`] names.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "alnum" => Self::Alnum,
            "alpha" => Self::Alpha,
            "digits" => Self::Digits,
            "hex" => Self::Hex,
            "upper_alnum" => Self::UpperAlnum,
            "token" => Self::Token,
            "token_dot" => Self::TokenDot,
            "base64" => Self::Base64,
            "path_seg" => Self::PathSeg,
            "non_ws_delim" => Self::NonWsDelim,
            _ => return None,
        })
    }

    /// A caller's explicit char set: non-empty, ASCII only (a non-ASCII
    /// byte class could split a scalar, which no rule may do).
    pub fn from_chars(chars: &str) -> Option<Self> {
        if chars.is_empty() || !chars.is_ascii() {
            return None;
        }
        Some(Self::Custom(chars.to_owned()))
    }

    /// Is `b` in the class's byte-level membership test? `non_ws_delim`
    /// accepts non-ASCII bytes here; its actual run walker decodes complete
    /// scalars so Unicode whitespace still terminates the run.
    pub fn contains(&self, b: u8) -> bool {
        match self {
            Self::Alnum => b.is_ascii_alphanumeric(),
            Self::Alpha => b.is_ascii_alphabetic(),
            Self::Digits => b.is_ascii_digit(),
            Self::Hex => b.is_ascii_hexdigit(),
            Self::UpperAlnum => b.is_ascii_digit() || b.is_ascii_uppercase(),
            Self::Token => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'),
            Self::TokenDot => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'),
            Self::Base64 => b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='),
            Self::PathSeg => b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'),
            Self::NonWsDelim => {
                !matches!(b, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c)
                    && !matches!(b, b',' | b';' | b'"' | b'\'' | b'\\')
            }
            Self::Custom(chars) => chars.as_bytes().contains(&b),
        }
    }

    /// Bytes retained by this charset in the compiled spec.
    pub(super) fn spec_bytes(&self) -> usize {
        match self {
            Self::Custom(chars) => chars.len(),
            _ => 0,
        }
    }
}

/// A rule's left/right anchor. The boundary holds when the adjacent scalar
/// is NOT in the set (`none` always holds).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Boundary {
    None,
    Word,
    Token,
    Exclude(Charset),
}

impl Boundary {
    /// The named boundaries, in documentation order.
    pub const NAMES: [&'static str; 3] = ["none", "word", "token"];

    /// A named boundary, or `None` for anything else.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "none" => Self::None,
            "word" => Self::Word,
            "token" => Self::Token,
            _ => return None,
        })
    }
}

/// One segment of a `segment`/`context` rule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Seg {
    Literal {
        value: String,
        case_insensitive: bool,
        capture: bool,
    },
    /// A charset run. `maximal` consumes the whole run (up to `max`), so a
    /// following segment must match right after it; `maximal = false`
    /// consumes exactly `min` (a fixed-width field). Both are one forward
    /// walk with no backtracking.
    Run {
        charset: Charset,
        min: usize,
        max: Option<usize>,
        maximal: bool,
        capture: bool,
    },
    /// `part (delim part)*`: a delimiter-separated run. The delimiter only
    /// belongs to the match when another part follows it, so a trailing
    /// delimiter is consumed only under `trailing_delim`.
    Delimited {
        delim: u8,
        charset: Charset,
        min_parts: usize,
        max_parts: Option<usize>,
        min_part_len: usize,
        max_part_len: Option<usize>,
        trailing_delim: bool,
        capture: bool,
    },
    /// `item (sep? item)*` bounded to `min..=max` iterations. `sep = None`
    /// concatenates the items (a repetition of fixed-width fields); a
    /// zero-width item never repeats, so the walk always advances.
    Repeat {
        item: Box<Seg>,
        min: usize,
        max: usize,
        sep: Option<String>,
        capture: bool,
    },
}

/// How a resolved span becomes output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Replace {
    /// The literal string, replacing the whole match.
    Literal(String),
    /// A template over `{label}` and `{rule}` only.
    Template(String),
    /// `<prefix>~<12 hex of sha256(salt || matched)>`, or `~<digest>` when
    /// `prefix` is `None`.
    Token(Option<String>),
    /// Delete the match.
    Drop,
    /// Preserve the match's non-secret frame and replace only the captured
    /// value sub-span with `mask` (falling back to the whole union when a
    /// fail-closed merge grew past the winning rule's bounds or left a losing
    /// candidate's redaction window uncovered).
    MaskCapture(String),
}

impl Replace {
    /// Reject a template placeholder that is not `{label}`/`{rule}`.
    pub(super) fn validate(&self) -> Result<()> {
        if let Self::Template(template) = self {
            let mut rest = template.as_str();
            while let Some(open) = rest.find('{') {
                if rest[..open].contains('}') {
                    return Err(RedactorError::new(format!(
                        "template has an unmatched '}}': {template:?}"
                    )));
                }
                let after = &rest[open + 1..];
                let Some(close) = after.find('}') else {
                    return Err(RedactorError::new(format!(
                        "template has an unclosed '{{': {template:?}"
                    )));
                };
                let name = &after[..close];
                if name != "label" && name != "rule" {
                    return Err(RedactorError::new(format!(
                        "unknown template placeholder {{{name}}}: only {{label}} and {{rule}} are allowed"
                    )));
                }
                rest = &after[close + 1..];
            }
            if rest.contains('}') {
                return Err(RedactorError::new(format!(
                    "template has an unmatched '}}': {template:?}"
                )));
            }
        }
        Ok(())
    }

    pub(super) fn spec_bytes(&self) -> usize {
        match self {
            Self::Literal(value) => value.len(),
            Self::Template(template) => template.len(),
            Self::Token(Some(prefix)) => prefix.len(),
            Self::Token(None) | Self::Drop => 0,
            Self::MaskCapture(mask) => mask.len(),
        }
    }
}

/// One built-in rule, by namespace: the atomic unit a `builtin` rule names.
///
/// A namespace preset string such as `"log:all"` selects a whole rule family
/// as ONE builtin, so it counts as one rule against [`MAX_RULES`], attributes
/// every match to the caller's `name`/`label`, and honours the same allowlists
/// and replacement as an individual builtin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BuiltinRule {
    Log(LogRule),
    /// A whole log rule preset: `"log:default"` or `"log:all"`.
    LogPreset(RuleSet),
    Secret(SecretRules),
    Pii(PiiRules),
}

impl BuiltinRule {
    /// Every preset spec [`Self::parse`] accepts, for the bindings' refusal
    /// messages: one list so Python, JSON, and WASM/TS name the same closed
    /// set.
    pub const PRESET_SPECS: [&'static str; 7] = [
        "log:default",
        "log:all",
        "secret:default",
        "secret:all",
        "pii:default",
        "pii:structured",
        "pii:all",
    ];

    /// The preset spellings as a refusal message's quoted list, e.g.
    /// `'log:default', 'log:all', ...`, so every binding names the same
    /// closed set.
    pub fn preset_specs_quoted() -> String {
        Self::PRESET_SPECS
            .iter()
            .map(|spec| format!("'{spec}'"))
            .collect::<Vec<_>>()
            .join(", ")
    }

    /// Parse `"log:<rule>"`, `"secret:<rule>"` or `"pii:<rule>"`, or one of
    /// the namespace presets (`"log:default"`, `"log:all"`, `"secret:default"`,
    /// `"secret:all"`, `"pii:default"`, `"pii:structured"`, `"pii:all"`).
    /// Invented aliases such as `"log:none"` or `"pii:rules"` are refused.
    pub fn parse(spec: &str) -> Option<Self> {
        let (namespace, name) = spec.split_once(':')?;
        match namespace {
            "log" => LogRule::from_name(name)
                .map(Self::Log)
                .or_else(|| RuleSet::from_preset(name).map(Self::LogPreset)),
            "secret" => SecretRules::from_name(name)
                .map(Self::Secret)
                .or_else(|| SecretRules::from_preset(name).map(Self::Secret)),
            "pii" => pii_impl::rules_from_name(name)
                .map(Self::Pii)
                .or_else(|| PiiRules::from_preset(name).map(Self::Pii)),
            _ => None,
        }
    }
}

/// How a `kv` rule's configured key relates to the text before the
/// delimiter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMatch {
    /// The key occupies the whole token before the delimiter.
    Exact,
    /// The key ends at a `separators` boundary of a longer key path.
    Segment,
    /// The key ends the text before the delimiter, wherever it starts.
    Substring,
}

impl KeyMatch {
    pub const NAMES: [&'static str; 3] = ["exact", "segment", "substring"];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "exact" => Self::Exact,
            "segment" => Self::Segment,
            "substring" => Self::Substring,
            _ => return None,
        })
    }
}

/// Where a `kv` key may start. An anchor judges the start of the enclosing
/// key token, not the matched key suffix, while replacement geometry still
/// targets the suffix. This is the whole `separators`-joined path under
/// `segment` (including a non-delimiter separator such as `/`), and the whole
/// run of key bytes under `substring`. Tokenization is ASCII by default and
/// registration-driven under Unicode substring folding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor {
    /// `?`, `&`, `;`, `,`, `{`, `[`, a quote, or start of text.
    Query,
    /// Whitespace, `&`, `;`, or start of text.
    Conninfo,
    /// A quoted key (`"key":`, `'key':`, `\"key\":`).
    Json,
    /// Line start or whitespace.
    Header,
}

impl Anchor {
    pub const NAMES: [&'static str; 4] = ["query", "conninfo", "json", "header"];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "query" => Self::Query,
            "conninfo" => Self::Conninfo,
            "json" => Self::Json,
            "header" => Self::Header,
            _ => return None,
        })
    }

    pub(super) fn holds(self, bytes: &[u8], token_start: usize, key_end: usize) -> bool {
        match self {
            Self::Query => {
                token_start == 0
                    || matches!(
                        bytes[token_start - 1],
                        b'?' | b'&' | b';' | b',' | b'{' | b'[' | b'"' | b'\'' | b'\\'
                    )
            }
            Self::Conninfo => {
                token_start == 0
                    || matches!(bytes[token_start - 1], b'&' | b';')
                    || bytes[token_start - 1].is_ascii_whitespace()
            }
            Self::Json => {
                let quoted_before =
                    token_start > 0 && matches!(bytes[token_start - 1], b'"' | b'\'' | b'\\');
                let quoted_after = matches!(bytes.get(key_end), Some(b'"' | b'\'' | b'\\'));
                quoted_before && quoted_after
            }
            Self::Header => {
                token_start == 0
                    || matches!(bytes[token_start - 1], b'\n' | b'\r')
                    || bytes[token_start - 1].is_ascii_whitespace()
            }
        }
    }
}

/// How a `kv` rule's value is quoted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuoteMode {
    /// `'…'`, `\` escapes.
    Single,
    /// `"…"`, `\` escapes.
    Double,
    /// `"…"`, or the repr-escaped `\"…\"` / `\'…\'`.
    JsonEscaped,
    /// libpq `'…'` with `''` doubling and `\` escapes.
    LibpqSingle,
    /// A run to whitespace/`&`/`;`/`,`/a quote.
    Unquoted,
}

impl QuoteMode {
    pub const NAMES: [&'static str; 5] = [
        "single",
        "double",
        "json_escaped",
        "libpq_single",
        "unquoted",
    ];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "single" => Self::Single,
            "double" => Self::Double,
            "json_escaped" => Self::JsonEscaped,
            "libpq_single" => Self::LibpqSingle,
            "unquoted" => Self::Unquoted,
            _ => return None,
        })
    }
}

/// Where a `context` rule's match ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RedactTarget {
    /// Redact the value segments after the trigger and separator.
    Value,
    /// Redact trigger, separator and value.
    Full,
}

impl RedactTarget {
    pub const NAMES: [&'static str; 2] = ["value", "full"];

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "value" => Self::Value,
            "full" => Self::Full,
            _ => return None,
        })
    }
}

/// One rule, before compilation: the shape the Python mapping and the Rust
/// tests both build. `kind` carries the per-kind fields; the rest is the
/// shared policy every kind accepts.
pub struct RuleSpec {
    pub name: String,
    pub label: Option<String>,
    pub priority: i16,
    pub stage: u8,
    pub validator: Option<Validator>,
    pub allow_prefixes: Vec<String>,
    pub allow_exact: Vec<String>,
    /// Compare `allow_prefixes`/`allow_exact` under ASCII case folding.
    /// Affects nothing but the allowlists, and is implied by no other field.
    pub allow_case_insensitive: bool,
    /// The rule's replacement. `None` means the `"***"` literal; the Python
    /// constructor folds its `default_replace` into every spec before
    /// compiling, so this fallback only applies to direct Rust callers.
    pub replace: Option<Replace>,
    pub kind: RuleSpecKind,
}

/// The per-kind fields of a [`RuleSpec`], uncompiled.
///
/// `#[non_exhaustive]` because a new rule kind is an additive feature, and a
/// caller's exhaustive match over the kinds would otherwise stop compiling on
/// a minor release.
#[non_exhaustive]
pub enum RuleSpecKind {
    /// One built-in rule, invoked atomically.
    Builtin { builtin: BuiltinRule },
    /// A marker set plus a charset-bounded tail. `escape_carveouts` admits a
    /// marker past a failed left boundary when an escape sequence ends right
    /// before it (`%2Fsk-…`, a `\uXXXX` escape, an ANSI CSI span), because
    /// that glue is formatting, not the marker's own token.
    Prefix {
        prefixes: Vec<String>,
        min_tail: usize,
        max_tail: Option<usize>,
        maximal: bool,
        tail_charset: Charset,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
        escape_carveouts: bool,
    },
    /// A bounded segment sequence, walked from each candidate start.
    Segment {
        segments: Vec<Seg>,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
    },
    /// A trigger phrase, a horizontal separator run, and a value. The
    /// separator may be zero to `max_sep_bytes` bytes long but at least one
    /// separator byte is required (otherwise the "context" is a prefix).
    Context {
        phrases: Vec<String>,
        value_segments: Vec<Seg>,
        sep_chars: String,
        max_sep_bytes: usize,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
        target: RedactTarget,
    },
    /// A `key = value` shape: the key is read backwards from each
    /// `=`/`:` delimiter, the value forwards. `key_match` scopes how much
    /// text before the delimiter counts as the key; `anchors` names the
    /// positions a key may start at (an empty list accepts any). The key
    /// lookup itself is `CompiledKeyMatcher`'s engine, so `split_camel_case`,
    /// `separator_equivalence`, and `case_fold` mean what they mean there.
    /// The legacy `segment` ASCII/non-equivalent left boundary reads
    /// `separators` literally rather than using the engine's folded separator mask.
    Kv {
        keys: Vec<String>,
        key_match: KeyMatch,
        separators: String,
        anchors: Vec<Anchor>,
        allow_spaces: bool,
        quote_modes: Vec<QuoteMode>,
        case_insensitive: bool,
        split_camel_case: bool,
        separator_equivalence: bool,
        case_fold: KeyCaseFold,
        preserve_key: bool,
    },
    /// A runtime set of literal strings, matched by one automaton. Every
    /// entry must be non-empty; the set as written is charged against
    /// [`MAX_SPEC_BYTES`] before duplicates are removed. `left`/`right`
    /// anchor each occurrence like any other rule's match.
    Literals {
        literals: Vec<String>,
        case_insensitive: bool,
        left: Boundary,
        right: Boundary,
    },
    /// Every RFC 3986 ASCII URL whose scheme is in `schemes`, reported as one
    /// whole token from the scheme's first byte through its path, query, and
    /// fragment. `schemes` is `1..=32` scheme spellings, ASCII-lowercased,
    /// deduplicated, and sorted at compile time; `allow_hosts` is at most 128
    /// host spellings (an exact hostname, IPv4 address, IPv6 literal, or a
    /// leading `*.domain` wildcard) whose URL tokens are exempt.
    ///
    /// The rule defines no capture, so `mask_capture` is refused, and a URL is
    /// meaningful as a whole, so `validator` is refused too.
    Url {
        schemes: Vec<String>,
        allow_hosts: Vec<String>,
    },
}

/// One reported span, in codepoint indices of the input text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SpanInfo {
    pub start: usize,
    pub end: usize,
    pub rule: String,
    pub label: String,
}

/// `scrub_report`'s answer: the scrubbed text, the per-rule counts in
/// first-fire order, and the redaction spans.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Report {
    pub text: String,
    pub counts: Vec<(String, usize)>,
    pub spans: Vec<SpanInfo>,
}

/// Everything [`CompiledRedactor::compile_with_options`] needs.
///
/// `#[non_exhaustive]` because every limit the engine grows is another field
/// here: a caller constructs one from [`Default`], so a new limit stays an
/// additive change rather than a break at every call site.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct CompiledRedactorOptions {
    /// `Replace.token` domain-separation salt: `None` is
    /// [`REDACTOR_DEFAULT_SALT`], `""` selects unsalted digests.
    pub salt: Option<String>,
    /// The most redactions one scan may report before it refuses.
    pub max_spans: Option<usize>,
    /// The most Unicode scalar values one scan may accept.
    pub max_input_chars: Option<usize>,
    /// What a limit overflow answers.
    pub limit_policy: LimitPolicy,
    /// How many value-changing rounds one scan may run (`1..=`[`MAX_ROUNDS`]).
    /// `1` is the single pass every earlier release shipped; a larger value
    /// repeats all four stages until a round makes no changing edits
    /// (cancelling edits across or within stages do not count as converged).
    /// When the round budget is spent, one non-recording confirmation pass
    /// checks for further edits.
    pub max_rounds: usize,
}

// Hand-written, not derived: a derived `Default` would put `max_rounds` at
// `0`, which compilation refuses, so every scan of a default option set would
// answer a refusal instead of the single pass it asks for.
impl Default for CompiledRedactorOptions {
    fn default() -> Self {
        Self {
            salt: None,
            max_spans: None,
            max_input_chars: None,
            limit_policy: LimitPolicy::default(),
            max_rounds: 1,
        }
    }
}
