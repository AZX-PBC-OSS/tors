//! Schema-guided repair and alignment: a port of json_repair's
//! `schema_repair.py` + `parser_schema.py` + `utils/pattern_properties.py`
//! with `json_repair`'s standard and salvage modes (upstream:
//! <https://github.com/mangiucugna/json_repair> by Stefano Baccianella, MIT,
//! commit 251d141786d0f6ff561f6ec04d90188a338e2470), plus tors-native
//! extensions and a different choice of validation engine.
//!
//! # What is ported, what is native
//!
//! The repair mechanics are upstream's: missing-value fills (`const`
//! \> `enum[0]` > `default` > type-derived), scalar coercion
//! (`"1"` -> `1`, `"yes"` -> `true`, `1` -> `"1"`), object/array alignment
//! (`required`, `properties`, `patternProperties`, `additionalProperties`,
//! `items` (single and tuple form), `additionalItems`, `minItems`,
//! `minProperties`), union semantics (`allOf` sequential, `oneOf`/`anyOf`
//! first-branch-that-validates, `type` lists), double-serialized-string
//! unwrapping, `$ref` resolution (`#/...` pointers only, `~0`/`~1`,
//! cycle detection), and every salvage behavior (fragment selection,
//! invalid-item dropping, list-to-object mapping, set-like objects, the
//! root single-item unwrap).
//!
//! What diverges, deliberately:
//!
//! - **Validation engine**: upstream delegates to the Python `jsonschema`
//!   package; tors uses the Rust `jsonschema` crate (drafts 4-2020-12,
//!   auto-detected like upstream's `validator_for`). Each call compiles one
//!   root validator and caches allOf-wrapped branch validators by subschema
//!   address inside the shared root tree (union branches keep `#/...` ref
//!   scope: the Python side's `evolve` equivalent); synthesized union
//!   branches are cached per root schema node and kind, and their
//!   validators are cached against those owned branch addresses, while
//!   any other transient node uses a content-keyed lane. The
//!   prepared-for-validation schema preserves the effective
//!   draft of each node: explicit `$schema` declarations (including draft-04
//!   and draft-07) are propagated to subschema wrappers, and tuple-form
//!   `items` is normalized to `prefixItems` only for 2020-12 validation
//!   while older drafts keep `items`-lists and `additionalItems`.
//!   Wording of validation failures follows the Rust crate (not the Python
//!   package's); instances containing non-finite numbers are rejected under
//!   schema mode (the Python side tolerates `NaN`, but JSON and serde_json
//!   cannot represent it); `BigInt` beyond `u64` validates through `f64`
//!   at the document boundary (lossy there only: a constrained SCHEMA
//!   position — `enum`/`const`/`minimum`/`maximum`/`exclusiveMinimum`/
//!   `exclusiveMaximum`/`multipleOf` — carrying such an integer refuses
//!   the schema outright with the position's JSON pointer, the fail-closed
//!   gate in `schema_bigint_refusal`, since the lossy compile of a
//!   constraint silently accepts neighboring values); `format` is never
//!   asserted (upstream passes no `format_checker` either: parity).
//! - **Top-level scalars and the sentinel operand**: the repair parser's
//!   grammar skips top-level digits outside containers (and unwinds a
//!   scalar whose inline repair failed), so when the fast path's value
//!   already failed the root schema and the in-place repair cannot win,
//!   the fall-through parse yields the `Str("")` "nothing recoverable"
//!   sentinel. The final validate's refusal then names the REAL value
//!   (mod.rs re-validates the strict fast path's scalar for the message:
//!   the enum/const/pattern miss, or `1e400`'s not-JSON-compatible
//!   overflow refusal — a >f64-max document refuses in schema mode with
//!   that message, where the schema-less spelling repairs to `inf`);
//!   without a strict fast-path value (prose, `skip_json_loads`) the
//!   sentinel's own message stands, and `skip_json_loads` keeps the
//!   repair parser's verdict even for a scalar the schema would accept.
//! - **tors-native repairs** (all recorded as diagnostics, all opt-out by
//!   simply not using schema mode): the key-normalization ladder
//!   (case/`snake`/`kebab`/`spaces` folding to an exact property) ahead of
//!   the fuzzy remap; the fuzzy remap itself; comma-separated-string to
//!   array recovery that wins only when it validates and upstream's wrap
//!   does not; digit-group-separator tolerance in numeric coercion; enum
//!   "did you mean" suggestions; RFC 3339 date normalization behind
//!   `format: date`/`date-time` (validity-gated: a rewrite the node's own
//!   `enum`/`const`/`pattern` refuses is skipped — a schema-valid raw
//!   spelling survives, normalize_keys' own rename invariant); enriched
//!   validation errors (message plus instance path).
//! - **Pydantic** models are accepted by the py layer (it calls
//!   `model_json_schema()`), not by this module: by the time a schema
//!   arrives here it is a plain JSON `Value`.
//!
//! # Ownership shape (a deliberate idiom note)
//!
//! The repairer holds the root schema, the salvage flag, a
//! `RefCell`-guarded diagnostics recorder, and the compiled root validator.
//! All repair methods take `&self`: the `&mut`-through-`RefCell` recorder
//! keeps the borrow checker satisfied without cloning subschemas out of the
//! tree: a line-by-line port would clone the schema at every `repair_value`
//! call (`&mut` cannot coexist with the `&self.root` borrows), which would
//! cost O(schema x nodes) memory on every repair. The recorder is a
//! `RefCell` (not thread-shared: each repair constructs its own repairer
//! inside one call), and no record borrow is ever held across a repair
//! call, so it cannot re-enter.

use regex::Regex;
use serde_json::Map;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, LazyLock, OnceLock};

use crate::fuzzy_impl::jaro_winkler;
use crate::json_repair::{
    DEADLINE_TAG, DeadlineMeter, Diagnostic, LINEAR_OBJECT_MAX, NumericLocale, RepairConfig,
    StrictError, Value, dumps, exact_decimal_of_float, loads_strict_with_deadline,
    normalize_big_int_text, py_float_repr, repair,
};

/// The schema-nesting cap, matching the parser side's `MAX_NESTING` shape:
/// a straight line from `repair_value` through `$ref` chains, `allOf`
/// folds and the validation-preparation walks. The 550-deep `allOf` and
/// 550-deep `properties` corpus payloads raise exactly this message.
const MAX_SCHEMA_DEPTH: usize = 200;

/// The schema-walk node budget (the canon walk's `MAX_WALK_NODES`
/// convention, same 2,000,000 value: the 12 MiB records corpus walks ~1M
/// nodes, the cap sits at 2x): the schema-constraint refusal walk below
/// is a plain tree pass, so it inherits the same DoS backstop — a schema
/// past the budget refuses outright instead of scanning unbounded. A
/// legitimate schema sits orders of magnitude below it (a 10k-property
/// schema is ~50k nodes); `$ref` sharing never multiplies the walk (the
/// walk is syntactic over the raw tree, it never dereferences a ref, so
/// shared structure is visited once).
const MAX_SCHEMA_WALK_NODES: usize = 2_000_000;

/// jaro-winkler score for the fuzzy key ladder (unique-best, target absent,
/// loss-or-failure gating: see the repair_object docs), and the lower
/// report-only bar for both keys and enum members.
const TYPO_REMAP_MIN: f64 = 0.75;
const TYPO_REMAP_MARGIN: f64 = 0.05;
const SUGGEST_MIN: f64 = 0.60;

/// Schema property count above which the fuzzy key ladder switches from an
/// exhaustive scan to the lazy bounded prefix/suffix candidate index, keeping
/// per-key fuzzy matching O(1) even when `deadline_ms` is omitted.
const FUZZY_LINEAR_MAX: usize = 64;
/// Maximum property slots retained per prefix/suffix bucket in `FuzzyKeyIndex`.
const FUZZY_BUCKET_CAP: usize = 16;
/// Hard per-key cap on candidate `jaro_winkler` evaluations under `FuzzyKeyIndex`.
const FUZZY_CANDIDATE_CAP: usize = 32;

// ============================================================
// Locale-aware numeric coercion: CLDR separator data, two compiled
// grammars, and the single-number extraction tier. Design invariants:
// the value's separators resolve by which grammar arm matched (never
// post-hoc text guessing); a known locale's own separators are
// normalized onto '.'/',' before parsing (data, not guessing); the
// Auto default assumes en-US for the separator-ambiguous shapes, but
// only schema-checked and disclosed (a reading the type or schema
// rejects is not a candidate, and `locale=` always overrides), while
// shapes no locale could resolve refuse with an actionable error: a
// mis-fixed value silently corrupts by 1000x, so nothing is guessed
// silently.
// ============================================================

/// A locale's grouping separator: a literal char, or the whitespace
/// class CLDR uses for NBSP/narrow-NBSP/space groupings (fr, ru, sv...).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum GroupSeparator {
    Char(char),
    Space,
}

/// One resolved locale's number-separator convention (CLDR's decimal
/// mark and grouping separator for the tag, or a caller's explicit dict),
/// plus the locale's month-name table for date normalization.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LocaleSpec {
    pub(crate) decimal: char,
    pub(crate) grouping: GroupSeparator,
}

impl LocaleSpec {
    /// The default convention (dot decimal, comma groups, English month
    /// names): the JSON spelling every locale shares.
    const DOT_COMMA: LocaleSpec = LocaleSpec {
        decimal: '.',
        grouping: GroupSeparator::Char(','),
    };

    /// A caller-supplied convention: one decimal char and one grouping
    /// char (a whitespace grouping char selects the whitespace class).
    pub fn custom(decimal: char, grouping: char) -> LocaleSpec {
        let grouping = if grouping.is_whitespace() {
            GroupSeparator::Space
        } else {
            GroupSeparator::Char(grouping)
        };
        LocaleSpec { decimal, grouping }
    }
}

/// BCP 47 tag -> CLDR separators: the language-default table with region
/// overrides, case-insensitive, `-` or `_` separated, language-only tags
/// taking the default region. Well-formed-but-unlisted tags resolve to
/// the dot/comma convention; Lakh-style grouping (en-IN, en-PK) is
/// unsupported and refused loudly rather than mis-read. The table is the
/// CLDR number-symbols data for the locales LLMs actually emit numbers
/// in: standard data, not a two-way invention.
pub fn locale_spec_from_tag(tag: &str) -> Option<LocaleSpec> {
    let tag = tag.trim().to_lowercase().replace('_', "-");
    let mut parts = tag.split('-');
    let language = parts.next()?;
    if language.is_empty() || !language.chars().all(|c| c.is_ascii_alphabetic()) {
        return None;
    }
    let region = parts.next().unwrap_or_default();
    if !region.is_empty() && !region.chars().all(|c| c.is_ascii_alphanumeric()) {
        return None;
    }
    match (language, region) {
        ("de", "ch") => Some(LocaleSpec {
            decimal: '.',
            grouping: GroupSeparator::Char('\u{2019}'),
        }),
        ("es", "419") | ("es", "mx") | ("es", "us") => Some(LocaleSpec::DOT_COMMA),
        // Lakh grouping is a different grouping shape, not a different
        // separator: unsupported, and the error says so.
        ("en", "in") | ("en", "pk") => None,
        _ => match language {
            "de" | "es" | "it" | "pt" | "nl" | "ca" | "el" | "sl" | "hr" | "sr" => {
                Some(LocaleSpec {
                    decimal: ',',
                    grouping: GroupSeparator::Char('.'),
                })
            }
            "fr" | "ru" | "uk" | "pl" | "cs" | "sk" | "da" | "fi" | "sv" | "ro" | "hu" | "vi"
            | "lt" | "lv" | "et" | "bg" | "no" | "nb" | "nn" => Some(LocaleSpec {
                decimal: ',',
                grouping: GroupSeparator::Space,
            }),
            // Arabic-script digits and separators, handled by the shared
            // normalization below.
            "ar" | "fa" | "ur" => Some(LocaleSpec {
                decimal: '\u{066B}',
                grouping: GroupSeparator::Char('\u{066C}'),
            }),
            _ => Some(LocaleSpec::DOT_COMMA),
        },
    }
}

/// The shared script normalization: CJK fullwidth forms and Arabic-Indic
/// digits onto ASCII, digit-group underscores dropped. An explicit table
/// of the forms that are unambiguous digits and punctuation: not an
/// NFKC pass, which would also fold superscripts ("5²" -> "52") and
/// corrupt values.
fn normalize_script(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '０'..='９' => char::from(b'0' + (c as u32 - '０' as u32) as u8),
            '٠'..='٩' => char::from(b'0' + (c as u32 - '٠' as u32) as u8),
            '۰'..='۹' => char::from(b'0' + (c as u32 - '۰' as u32) as u8),
            '＋' => '+',
            '－' => '-',
            '．' => '.',
            '，' => ',',
            '％' => '%',
            '_' => '\0',
            other => other,
        })
        .filter(|c| *c != '\0')
        .collect()
}

/// Locale-aware normalization: the script pass, then the locale's own
/// decimal mark onto '.' and its grouping separator onto ','. After this,
/// every locale's numbers are in the one canonical shape the grammars
/// below parse: German "1,234" becomes "1.234" (the comma was the
/// decimal), French "1 234,56" becomes "1,234.56".
fn normalize_locale(text: &str, spec: &LocaleSpec) -> String {
    normalize_script(text)
        .chars()
        .map(|c| {
            if c == spec.decimal {
                '.'
            } else if c == ','
                || match spec.grouping {
                    GroupSeparator::Char(group) => c == group,
                    GroupSeparator::Space => c.is_whitespace(),
                }
            {
                ','
            } else {
                c
            }
        })
        .collect()
}

/// The number-token grammars, compiled once into linear-time automata
/// (the `regex` crate: no backtracking class exists for these). Structural
/// arms run in every mode because structure beats locale: repeated comma
/// groups with an optional dot fraction (`1,234,567.89`: repetition
/// proves grouping, a decimal mark appears exactly once), one comma group
/// plus a dot fraction (`1,234.56`: the dot proves the commas group),
/// and the European mirror (`1.234,56`: dot groups, comma decimal).
/// The known grammar adds the single comma group: with a locale in hand
/// the ambiguity is already resolved (its decimal mark was normalized),
/// so `1,234` is one token. The plain arm runs last in both so ambiguous
/// shapes fall through it and split into two tokens: the Auto refusal
/// that keeps a wrong 1000x reading impossible.
static NUMBER_TOKEN_AUTO: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"[-+]?(?P<us_multi>\d{1,3}(?:,\d{3}){2,}(?:\.\d+)?)",
        r"|(?P<us_group_frac>\d{1,3},\d{3}\.\d+)",
        r"|(?P<eu_struct>\d{1,3}(?:\.\d{3})+,\d+)",
        r"|(?P<plain>\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)",
    ))
    .expect("the number-token grammar is a compile-time constant")
});
static NUMBER_TOKEN_KNOWN: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"[-+]?(?P<us_multi>\d{1,3}(?:,\d{3}){2,}(?:\.\d+)?)",
        r"|(?P<us_group_frac>\d{1,3},\d{3}\.\d+)",
        r"|(?P<eu_struct>\d{1,3}(?:\.\d{3})+,\d+)",
        r"|(?P<us_single>\d{1,3},\d{3})",
        r"|(?P<plain>\d+(?:\.\d+)?(?:[eE][-+]?\d+)?)",
    ))
    .expect("the number-token grammar is a compile-time constant")
});

/// One extracted number: the token with its separators resolved by the
/// arm that matched (the European arm drops dot groups and turns the
/// comma into the decimal point; every other arm drops comma groups),
/// and whether a `%` qualifies it: percent values coerce as fractions
/// ("50%" is 0.5, "200%" is 2).
struct ExtractedNumber {
    token: String,
    percent: bool,
}

/// The single-number extraction tier: when a number-typed field holds a
/// string that is not a number even modulo formatting, look for exactly
/// one number token in it: the model's answer with prose or symbols
/// around it ("$1,234.56", "USD 50", "about 50 dollars"). Zero tokens or
/// more than one is ambiguous data ("between 10 and 20") and
/// returns None: the value stays a string for validation to judge,
/// never a guess. A lone `-` between prose and the token (after currency
/// symbols and whitespace) negates it ("-$50.0" -> -50), the one sign
/// position the grammar itself cannot see.
fn extract_single_number(text: &str, locale: NumericLocale) -> Option<ExtractedNumber> {
    let (normalized, grammar) = match locale {
        NumericLocale::Known(spec) => (normalize_locale(text, &spec), &*NUMBER_TOKEN_KNOWN),
        NumericLocale::Auto => (normalize_script(text), &*NUMBER_TOKEN_AUTO),
    };
    let mut captures = grammar.captures_iter(&normalized);
    let first = captures.next()?;
    if captures.next().is_some() {
        return None;
    }
    let whole = first.get(0).expect("group 0 is the whole match");
    // A separator immediately before the match means the grammar dropped
    // a decimal marker (".5" -> "5"): the token is not the number the
    // text carried (".5" must never coerce to 5 on an integer field)
    // so no single number exists. (Grouping arms match their separators
    // inside the token, so this only fires on the dropped-marker shape.)
    if normalized[..whole.start()].ends_with(['.', ',']) {
        return None;
    }
    let percent = normalized[whole.end()..].trim_start().starts_with('%');
    let mut token: String = if first.name("eu_struct").is_some() {
        whole
            .as_str()
            .chars()
            .filter(|c| *c != '.')
            .map(|c| if c == ',' { '.' } else { c })
            .collect()
    } else {
        whole.as_str().chars().filter(|c| *c != ',').collect()
    };
    let prefix: String = normalized[..whole.start()]
        .chars()
        .filter(|c| *c == '-' || c.is_whitespace())
        .collect();
    if prefix.trim() == "-" {
        token.insert(0, '-');
    }
    Some(ExtractedNumber { token, percent })
}

/// The European mirror convention (comma decimal, dot groups): the
/// second candidate in Auto mode's schema-checked ambiguity resolution.
const EU_MIRROR: LocaleSpec = LocaleSpec {
    decimal: ',',
    grouping: GroupSeparator::Char('.'),
};

/// The regex metacharacters upstream's patternProperties subset does not
/// support: any pattern whose literal remainder uses one is skipped and
/// reported through the unsupported list.
const UNSUPPORTED_REGEX_TOKENS: [char; 14] = [
    '.', '^', '$', '*', '+', '?', '{', '}', '[', ']', '|', '(', ')', '\\',
];

/// Resolved schema, the Rust shape of upstream's `dict | bool` after `$ref`
/// resolution. There is no `False` variant on purpose: a `false` schema
/// raises `"Schema does not allow any values."` at every call site (the
/// parser's `_resolve_schema_for_parse` behavior), produced inside
/// [`resolve_schema_at`].
pub(crate) enum ResolvedSchema<'a> {
    True,
    Schema(&'a Value),
}

/// The declared `type` keyword in its two spellings: one name, or a list
/// of names (the union branch repair synthesizes one single-type schema
/// per member).
enum ExpectedType {
    One(String),
    Many(Vec<String>),
}

/// The fate of one array item under schema repair: kept (the repaired
/// value), dropped (salvage only, recorded), or failed (standard mode,
/// the error propagates: upstream raises here).
enum ItemFate {
    Keep(Value),
    Drop,
    Fail(String),
}

/// A successful fold-compatibility repair, retained so the property pass
/// does not recursively repair the same subtree a second time.
struct RepairedRemap {
    value: Value,
    diagnostics: Vec<Diagnostic>,
}

/// One repair input node. Owned inputs move through the repair with zero
/// value copies; borrowed inputs drive the speculative fold-compatibility
/// probe, leaving the caller's original intact so a failed attempt can
/// still fall back to it. The two modes share every repair decision, so the
/// repaired output is identical either way.
enum RepairInput<'a> {
    Owned(Value),
    Borrowed(&'a Value),
}

impl<'a> RepairInput<'a> {
    fn as_value(&self) -> &Value {
        match self {
            RepairInput::Owned(value) => value,
            RepairInput::Borrowed(value) => value,
        }
    }

    fn into_owned(self) -> Value {
        match self {
            RepairInput::Owned(value) => value,
            RepairInput::Borrowed(value) => value.clone(),
        }
    }

    /// A second input for the same node: a borrowed node stays borrowed
    /// (no copy); an owned node clones, matching the previous uses that
    /// needed the original alongside the consumed copy.
    fn duplicate(&self) -> RepairInput<'a> {
        match self {
            RepairInput::Owned(value) => RepairInput::Owned(value.clone()),
            RepairInput::Borrowed(value) => RepairInput::Borrowed(value),
        }
    }

    /// Convert a scalar node to an owned `Value`, cloning only that leaf in
    /// borrowed mode. Containers come back untouched so callers can reject
    /// them without copying a subtree.
    fn try_into_scalar(self) -> Result<Value, Self> {
        match self.as_value() {
            Value::Array(_) | Value::Object(_) => Err(self),
            _ => Ok(self.into_owned()),
        }
    }

    fn into_object_entries(self) -> Result<Vec<(String, RepairInput<'a>)>, Self> {
        match self {
            RepairInput::Owned(Value::Object(entries)) => Ok(entries
                .into_iter()
                .map(|(key, value)| (key, RepairInput::Owned(value)))
                .collect()),
            RepairInput::Borrowed(Value::Object(entries)) => Ok(entries
                .iter()
                .map(|(key, value)| (key.clone(), RepairInput::Borrowed(value)))
                .collect()),
            other => Err(other),
        }
    }

    fn into_array_items(self) -> Result<Vec<RepairInput<'a>>, Self> {
        match self {
            RepairInput::Owned(Value::Array(items)) => {
                Ok(items.into_iter().map(RepairInput::Owned).collect())
            }
            RepairInput::Borrowed(Value::Array(items)) => {
                Ok(items.iter().map(RepairInput::Borrowed).collect())
            }
            other => Err(other),
        }
    }
}

/// Normalize missing values over either input mode. Owned inputs move; a
/// borrowed input is rebuilt from its own leaves once, leaving the borrowed
/// original untouched.
fn normalize_missing_values_input(value: RepairInput<'_>) -> Result<Value, String> {
    match value {
        RepairInput::Owned(value) => normalize_missing_values(value),
        RepairInput::Borrowed(value) => normalize_missing_values(value.clone()),
    }
}

/// The refusal a scalar coercion reports for a value whose shape cannot
/// satisfy `kind`, shared by `coerce_scalar` and the borrowed container
/// fast-reject so both spell the same message.
fn coerce_type_error(kind: &str, path: &str) -> String {
    match kind {
        "string" => format!("Expected string at {path}."),
        "integer" => format!("Expected integer at {path}."),
        "number" => format!("Expected number at {path}."),
        "boolean" => format!("Expected boolean at {path}."),
        "null" => format!("Expected null at {path}."),
        _ => format!("Unsupported schema type {kind} at {path}."),
    }
}

/// The tors-native key ladder's verdict for one unknown key: remap onto a
/// schema property (both tiers), a report-only suggestion, or nothing.
enum Ladder {
    Remap(String, Option<RepairedRemap>),
    Suggest(String),
    Nothing,
}

/// Short lowercased prefix/suffix/length signature used to shortlist fuzzy key
/// candidates in O(1) on wide schemas (`properties.len() > FUZZY_LINEAR_MAX`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum FuzzySig {
    Prefix4(char, char, char, char),
    Suffix4(char, char, char, char),
    FirstLastLen(char, char, u8),
    Prefix3(char, char, char),
    Suffix3(char, char, char),
    Prefix2(char, char),
    Suffix2(char, char),
    Prefix1(char),
}

#[derive(Clone, Debug, Default)]
struct FuzzyBucket {
    slots: Vec<usize>,
    truncated: bool,
}

impl FuzzyBucket {
    fn push(&mut self, slot: usize) {
        if self.slots.len() < FUZZY_BUCKET_CAP {
            self.slots.push(slot);
        } else {
            self.truncated = true;
        }
    }
}

#[derive(Clone, Debug, Default)]
struct FuzzyKeyIndex {
    buckets: HashMap<FuzzySig, FuzzyBucket>,
    /// Dedicated bucket for 1- and 2-character properties so short keys
    /// participate in fuzzy matching without crowding broader buckets.
    short_keys: FuzzyBucket,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct FuzzyCandidate {
    slot: usize,
    /// True when this slot came from at least one non-truncated signature
    /// bucket (and the non-truncated union did not overflow
    /// [`FUZZY_CANDIDATE_CAP`]).
    from_complete_bucket: bool,
}

#[derive(Clone, Debug, Default)]
struct FuzzyShortlist {
    candidates: Vec<FuzzyCandidate>,
    /// True when any consulted bucket overflowed [`FUZZY_BUCKET_CAP`] or
    /// [`FUZZY_CANDIDATE_CAP`] was reached.
    any_truncated: bool,
    /// True when even the non-truncated buckets overflowed
    /// [`FUZZY_CANDIDATE_CAP`].
    complete_cap_hit: bool,
}

impl FuzzyShortlist {
    fn push_bucket(&mut self, bucket: &FuzzyBucket, complete_only: bool) {
        if bucket.truncated {
            self.any_truncated = true;
            if complete_only {
                return;
            }
        } else if !complete_only {
            return;
        }
        for &slot in &bucket.slots {
            if self.candidates.iter().any(|c| c.slot == slot) {
                continue;
            }
            if self.candidates.len() >= FUZZY_CANDIDATE_CAP {
                self.any_truncated = true;
                if complete_only {
                    self.complete_cap_hit = true;
                }
                break;
            }
            self.candidates.push(FuzzyCandidate {
                slot,
                from_complete_bucket: complete_only,
            });
        }
    }
}

/// Lowercased leading/trailing characters and bounded character length
/// extracted in O(1) time (inspecting at most 255 scalars) with zero heap
/// allocation.
struct KeyEdges {
    first: [char; 4],
    first_len: usize,
    /// Trailing lowercased characters in reverse order (`tail[0]` is the last char).
    tail: [char; 4],
    tail_len: usize,
    /// Exact char count up to 255; saturates at 255 for longer keys.
    char_len: usize,
}

fn extract_key_edges(name: &str) -> KeyEdges {
    let char_len = name.chars().take(u8::MAX as usize).count();
    let mut first = ['\0'; 4];
    let mut first_len = 0usize;
    for ch in name.chars().take(4).flat_map(char::to_lowercase) {
        if first_len < 4 {
            first[first_len] = ch;
            first_len += 1;
        }
    }
    let mut tail = ['\0'; 4];
    let mut tail_len = 0usize;
    for raw in name.chars().rev().take(4) {
        let mut buf = ['\0'; 4];
        let mut n = 0usize;
        for c in raw.to_lowercase() {
            if n < 4 {
                buf[n] = c;
                n += 1;
            }
        }
        for &c in buf[..n].iter().rev() {
            if tail_len < 4 {
                tail[tail_len] = c;
                tail_len += 1;
            }
        }
        if tail_len == 4 {
            break;
        }
    }
    KeyEdges {
        first,
        first_len,
        tail,
        tail_len,
        char_len,
    }
}

/// Extract up to 8 lowercased index signatures for a schema property in O(1)
/// time with zero heap allocation.
fn fuzzy_index_signatures(edges: &KeyEdges) -> [Option<FuzzySig>; 8] {
    let len_u8 = edges.char_len.min(u8::MAX as usize) as u8;
    let p4 = (edges.first_len == 4).then_some(FuzzySig::Prefix4(
        edges.first[0],
        edges.first[1],
        edges.first[2],
        edges.first[3],
    ));
    let s4 = (edges.tail_len == 4).then_some(FuzzySig::Suffix4(
        edges.tail[3],
        edges.tail[2],
        edges.tail[1],
        edges.tail[0],
    ));
    let fll = (edges.char_len >= 2 && edges.first_len >= 1 && edges.tail_len >= 1).then_some(
        FuzzySig::FirstLastLen(edges.first[0], edges.tail[0], len_u8),
    );
    let p3 = (edges.first_len >= 3).then_some(FuzzySig::Prefix3(
        edges.first[0],
        edges.first[1],
        edges.first[2],
    ));
    let s3 = (edges.tail_len >= 3).then_some(FuzzySig::Suffix3(
        edges.tail[2],
        edges.tail[1],
        edges.tail[0],
    ));
    let p2 = (edges.first_len >= 2).then_some(FuzzySig::Prefix2(edges.first[0], edges.first[1]));
    let s2 = (edges.tail_len >= 2).then_some(FuzzySig::Suffix2(edges.tail[1], edges.tail[0]));
    // Only properties with <= 6 chars can reach TYPO_REMAP_MIN (0.75) against
    // a 1-character key, keeping Prefix1 buckets small and selective.
    let p1 = (edges.char_len >= 1 && edges.char_len <= 6 && edges.first_len >= 1)
        .then_some(FuzzySig::Prefix1(edges.first[0]));
    [p4, s4, fll, p3, s3, p2, s2, p1]
}

/// Extract up to 10 lowercased query signatures (most specific first, including
/// length ± 1 `FirstLastLen` probes for single-character insertions/deletions).
fn fuzzy_query_signatures(edges: &KeyEdges) -> [Option<FuzzySig>; 10] {
    let len_u8 = edges.char_len.min(u8::MAX as usize) as u8;
    let p4 = (edges.first_len == 4).then_some(FuzzySig::Prefix4(
        edges.first[0],
        edges.first[1],
        edges.first[2],
        edges.first[3],
    ));
    let s4 = (edges.tail_len == 4).then_some(FuzzySig::Suffix4(
        edges.tail[3],
        edges.tail[2],
        edges.tail[1],
        edges.tail[0],
    ));
    let has_ends = edges.char_len >= 2 && edges.first_len >= 1 && edges.tail_len >= 1;
    let fll_eq = has_ends.then_some(FuzzySig::FirstLastLen(
        edges.first[0],
        edges.tail[0],
        len_u8,
    ));
    let fll_minus =
        (has_ends && edges.char_len >= 3 && edges.char_len < u8::MAX as usize).then_some(
            FuzzySig::FirstLastLen(edges.first[0], edges.tail[0], len_u8 - 1),
        );
    let fll_plus = (has_ends && edges.char_len + 1 < u8::MAX as usize).then_some(
        FuzzySig::FirstLastLen(edges.first[0], edges.tail[0], len_u8 + 1),
    );
    let p3 = (edges.first_len >= 3).then_some(FuzzySig::Prefix3(
        edges.first[0],
        edges.first[1],
        edges.first[2],
    ));
    let s3 = (edges.tail_len >= 3).then_some(FuzzySig::Suffix3(
        edges.tail[2],
        edges.tail[1],
        edges.tail[0],
    ));
    let p2 = (edges.first_len >= 2).then_some(FuzzySig::Prefix2(edges.first[0], edges.first[1]));
    let s2 = (edges.tail_len >= 2).then_some(FuzzySig::Suffix2(edges.tail[1], edges.tail[0]));
    let p1 = (edges.char_len >= 1 && edges.char_len <= 2 && edges.first_len >= 1)
        .then_some(FuzzySig::Prefix1(edges.first[0]));
    [p4, s4, fll_eq, fll_minus, fll_plus, p3, s3, p2, s2, p1]
}

/// parser_schema.py's object config: the guidance for one object schema,
/// borrowing its property schemas from the repairer's immutable root tree.
/// Every document key consults `properties` by name (the extras loops in
/// `repair_object`/`normalize_keys`/`suggest_scan`/`prenormalize_dates`)
/// and every unknown key consults the fold tier, so a wide schema turned
/// each into an O(properties) scan per document key; the 40k-property
/// repro measured ~200x at 16x the input. The lookup tables live in a
/// shared [`ObjectSchemaIndex`] cached per root schema node, so an array
/// of many objects under one wide item schema builds them once rather
/// than per container.
#[derive(Debug)]
pub(crate) struct ObjectSchemaConfig<'a> {
    pub properties: &'a [(String, Value)],
    pub pattern_properties: Option<&'a Value>,
    pub additional_properties: Option<&'a Value>,
    /// Shared derived lookup state (required names and the lazy wide-schema
    /// indices); absent for a non-object schema.
    index: Option<Arc<ObjectSchemaIndex>>,
}

/// Derived wide-object lookup state for one object schema node. Property
/// names keep schema order (the emission pass's output order), the key
/// index keeps first occurrence, and the fold index collects every match
/// in schema order. The maps build lazily past their thresholds and are
/// shared across containers parsed under the same root schema node.
#[derive(Debug)]
struct ObjectSchemaIndex {
    required: Vec<String>,
    /// Property-name -> slot in `properties` (first occurrence), built
    /// lazily past [`LINEAR_OBJECT_MAX`].
    index: OnceLock<HashMap<String, usize>>,
    /// fold_key(property) -> property slots (schema order), built lazily
    /// past [`LINEAR_OBJECT_MAX`]: the fold tier's per-unknown-key sweep.
    fold_index: OnceLock<HashMap<String, Vec<usize>>>,
    /// Prefix/suffix candidate index built lazily past
    /// [`FUZZY_LINEAR_MAX`] so fuzzy key matching stays O(1) per unknown
    /// key on wide schemas.
    fuzzy_index: OnceLock<FuzzyKeyIndex>,
}

impl ObjectSchemaIndex {
    fn new(entries: &[(String, Value)]) -> Self {
        // Upstream stores required as a Python set: duplicates collapse.
        // The Vec keeps first-occurrence order (stable error messages) with
        // the same collapse. The `seen` set is the same wide-shape guard as
        // the property indexes: the Vec `any` scan is O(required^2); a
        // 40k-name required list spent ~2s right here.
        let required = match get(entries, "required") {
            Some(Value::Array(names)) => {
                let mut seen_set: HashSet<&str> = HashSet::with_capacity(names.len());
                let mut seen: Vec<String> = Vec::new();
                for name in names {
                    if let Value::Str(name) = name
                        && seen_set.insert(name.as_str())
                    {
                        seen.push(name.clone());
                    }
                }
                seen
            }
            _ => Vec::new(),
        };
        ObjectSchemaIndex {
            required,
            index: OnceLock::new(),
            fold_index: OnceLock::new(),
            fuzzy_index: OnceLock::new(),
        }
    }

    fn property_slot(&self, properties: &[(String, Value)], key: &str) -> Option<usize> {
        let map = self.index.get_or_init(|| {
            let mut map: HashMap<String, usize> = HashMap::with_capacity(properties.len());
            for (slot, (name, _)) in properties.iter().enumerate() {
                map.entry(name.clone()).or_insert(slot);
            }
            map
        });
        map.get(key).copied()
    }

    fn fold_hits<'a>(&self, properties: &'a [(String, Value)], folded: &str) -> Vec<&'a String> {
        let map = self.fold_index.get_or_init(|| {
            let mut map: HashMap<String, Vec<usize>> = HashMap::with_capacity(properties.len());
            for (slot, (name, _)) in properties.iter().enumerate() {
                map.entry(fold_key(name)).or_default().push(slot);
            }
            map
        });
        map.get(folded)
            .map(|slots| {
                slots
                    .iter()
                    .filter_map(|&slot| properties.get(slot))
                    .map(|(k, _)| k)
                    .collect()
            })
            .unwrap_or_default()
    }

    fn fuzzy_candidates(&self, properties: &[(String, Value)], key: &str) -> FuzzyShortlist {
        let index = self.fuzzy_index.get_or_init(|| {
            let mut buckets: HashMap<FuzzySig, FuzzyBucket> =
                HashMap::with_capacity(properties.len() * 2);
            let mut short_keys = FuzzyBucket::default();
            for (slot, (name, _)) in properties.iter().enumerate() {
                let edges = extract_key_edges(name);
                if edges.char_len >= 1 && edges.char_len <= 2 {
                    short_keys.push(slot);
                }
                for sig in fuzzy_index_signatures(&edges).into_iter().flatten() {
                    buckets.entry(sig).or_default().push(slot);
                }
            }
            FuzzyKeyIndex {
                buckets,
                short_keys,
            }
        });
        let edges = extract_key_edges(key);
        let sigs = fuzzy_query_signatures(&edges);
        let include_short = edges.char_len >= 1 && edges.char_len <= 2;

        let mut shortlist = FuzzyShortlist::default();

        // Pass 1: non-truncated (complete) buckets first so discriminating
        // signatures are never crowded out by an overflowing prefix bucket.
        for sig in sigs.into_iter().flatten() {
            if let Some(bucket) = index.buckets.get(&sig) {
                shortlist.push_bucket(bucket, true);
            }
            if shortlist.complete_cap_hit {
                break;
            }
        }
        if !shortlist.complete_cap_hit && include_short && !index.short_keys.slots.is_empty() {
            shortlist.push_bucket(&index.short_keys, true);
        }

        // Pass 2: fill any remaining budget from truncated buckets so rivals
        // and report-only suggestions still surface on crowded namespaces.
        if shortlist.candidates.len() < FUZZY_CANDIDATE_CAP {
            for sig in sigs.into_iter().flatten() {
                if let Some(bucket) = index.buckets.get(&sig) {
                    shortlist.push_bucket(bucket, false);
                }
                if shortlist.candidates.len() >= FUZZY_CANDIDATE_CAP {
                    break;
                }
            }
            if shortlist.candidates.len() < FUZZY_CANDIDATE_CAP
                && include_short
                && !index.short_keys.slots.is_empty()
            {
                shortlist.push_bucket(&index.short_keys, false);
            }
        }

        shortlist.candidates.sort_unstable_by_key(|c| c.slot);
        shortlist
    }
}

impl<'a> ObjectSchemaConfig<'a> {
    fn empty() -> Self {
        ObjectSchemaConfig {
            properties: &[],
            pattern_properties: None,
            additional_properties: None,
            index: None,
        }
    }

    pub(crate) fn property(&self, key: &str) -> Option<&'a Value> {
        if self.properties.len() <= LINEAR_OBJECT_MAX {
            return self
                .properties
                .iter()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v);
        }
        let index = self.index.as_ref()?;
        let slot = index.property_slot(self.properties, key)?;
        self.properties.get(slot).map(|(_, v)| v)
    }

    /// The fold tier's hits, in schema order (the linear scan's exact
    /// result): every property whose fold equals `folded`.
    fn fold_hits(&self, folded: &str) -> Vec<&'a String> {
        if self.properties.len() <= LINEAR_OBJECT_MAX {
            return self
                .properties
                .iter()
                .filter(|(prop, _)| fold_key(prop) == folded)
                .map(|(prop, _)| prop)
                .collect();
        }
        let Some(index) = self.index.as_ref() else {
            return Vec::new();
        };
        index.fold_hits(self.properties, folded)
    }

    /// Shortlist up to [`FUZZY_CANDIDATE_CAP`] property slots sharing a
    /// discriminating prefix, suffix, first/last+length, or short-key
    /// signature with `key`. Non-truncated buckets are collected first so
    /// high-cardinality prefixes never crowd out specific matches.
    fn fuzzy_candidates(&self, key: &str) -> FuzzyShortlist {
        let Some(index) = self.index.as_ref() else {
            return FuzzyShortlist::default();
        };
        index.fuzzy_candidates(self.properties, key)
    }

    pub(crate) fn required(&self) -> &[String] {
        self.index
            .as_ref()
            .map_or(&[], |index| index.required.as_slice())
    }
}

/// parser_schema.py's array config: `items_list` is the draft-07 tuple
/// form, `items_schema` the single-schema form, `additional_items` the
/// tuple tail rule. All three fields borrow the repairer's root tree.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ArraySchemaConfig<'a> {
    pub items_schema: Option<&'a Value>,
    pub items_list: Option<&'a [Value]>,
    pub additional_items: Option<&'a Value>,
}

/// The internal `$ref`-chain walker step: [`resolve_schema_at`] maps
/// `False` to the catalog error and shapes the other two, while the
/// internal object/array-shape checks treat `False` (and `True`) as "not
/// that shape" without raising.
enum Chain<'a> {
    True,
    False,
    Schema(&'a Value),
}

/// The `$ref` chain walker over an explicit root reference: `"#/..."` JSON
/// pointers only (`~0`/`~1` unescaping in upstream's order), ref-string
/// cycle detection, boolean targets terminating the chain. Non-dict
/// non-bool schemas, non-string `$ref`s, foreign ref spellings, and
/// unresolvable pointers all raise upstream's catalog messages.
///
/// Taking `root` as a parameter keeps the result's lifetime tied to the
/// caller's root handle rather than to a `&SchemaRepairer` borrow, so
/// parser subschema references can point into the heap-stable root tree
/// while the repairer moves through `with_repairer`.
fn resolve_chain_in<'a>(root: &'a Value, schema: &'a Value) -> Result<Chain<'a>, String> {
    if let Value::Bool(true) = schema {
        return Ok(Chain::True);
    }
    if let Value::Bool(false) = schema {
        return Ok(Chain::False);
    }
    let Value::Object(_) = schema else {
        return Err("Schema must be an object.".into());
    };
    let mut current = schema;
    let mut seen: Vec<&str> = Vec::new();
    loop {
        let Value::Object(entries) = current else {
            return Err("Schema must be an object.".into());
        };
        let Some(reference) = entries.iter().find(|(k, _)| k == "$ref").map(|(_, v)| v) else {
            return Ok(Chain::Schema(current));
        };
        if seen.len() > MAX_SCHEMA_DEPTH {
            return Err(
                "Input schema nesting exceeds the supported schema recursion depth.".into(),
            );
        }
        let Value::Str(reference) = reference else {
            return Err("$ref must be a string.".into());
        };
        if seen.contains(&reference.as_str()) {
            return Err(format!("Circular $ref detected: {reference}"));
        }
        seen.push(reference);
        let Some(pointer) = reference.strip_prefix("#/") else {
            return Err(format!("Unsupported $ref: {reference}"));
        };
        let mut node: &Value = root;
        for raw in pointer.split('/') {
            // Upstream unescapes ~1 before ~0 (the order matters for a
            // literal "~1" key: it must survive as "~1", not become "/").
            let part = raw.replace("~1", "/").replace("~0", "~");
            let Value::Object(members) = node else {
                return Err(format!("Unresolvable $ref: {reference}"));
            };
            node = match members.iter().find(|(k, _)| *k == part) {
                Some((_, value)) => value,
                None => return Err(format!("Unresolvable $ref: {reference}")),
            };
        }
        match node {
            Value::Bool(true) => return Ok(Chain::True),
            Value::Bool(false) => return Ok(Chain::False),
            Value::Object(_) => current = node,
            _ => return Err(format!("Unresolvable $ref: {reference}")),
        }
    }
}

/// The parser-facing resolver over an explicit root reference: `false`
/// raises, `true` passes unguided, dicts return borrowed from either
/// `schema` or `root`. The lifetime belongs to the caller's root handle.
pub(crate) fn resolve_schema_at<'a>(
    root: &'a Value,
    schema: &'a Value,
) -> Result<ResolvedSchema<'a>, String> {
    match resolve_chain_in(root, schema)? {
        Chain::True => Ok(ResolvedSchema::True),
        Chain::False => Err("Schema does not allow any values.".into()),
        Chain::Schema(resolved) => Ok(ResolvedSchema::Schema(resolved)),
    }
}

/// The schema layer: upstream's `SchemaRepairer`, owned by the repair call
/// (constructed by `repair()`, moved into the parser for schema-guided
/// parsing, taken back for the final validation).
pub(crate) struct SchemaRepairer {
    /// The owned root schema behind a shared handle so its tree, and every
    /// subschema address derived from it, stays stable when the repairer is
    /// moved into the parser and taken back for final validation.
    root: Arc<Value>,
    /// The draft in force at the root, detected from its `$schema` (the
    /// crate default when absent). Propagated into subschema compilation.
    draft: jsonschema::Draft,
    salvage: bool,
    /// The caller's numeric-locale knowledge (never guessed): resolves the
    /// locale-ambiguous number formats during string coercion.
    locale: NumericLocale,
    recorded: RefCell<Option<Vec<Diagnostic>>>,
    root_validator: Result<jsonschema::Validator, String>,
    /// Compiled subschema validators, keyed by the resolved schema's
    /// address (upstream caches by `id(schema)` with an identity recheck;
    /// pointer identity is the Rust spelling, stable because every
    /// subschema reference points into this call's own schema tree).
    /// Union repair (per branch, per value) and the tier-4 ambiguity
    /// probe otherwise recompile the same wrapper per call.
    ///
    /// The "points into this call's own schema tree" premise is ENFORCED,
    /// not assumed: `root_addresses` below records every object node of
    /// `self.root`, and only addresses in that set may use this map. A
    /// transient schema whose storage the repairer does not own can be
    /// freed and its address REUSED, so an address-keyed hit could validate
    /// one schema against another's compiled validator (a
    /// `["string","integer"]` union with `maxLength` rejected its integer
    /// branch with the string branch's validator). Synthesized branches use
    /// their own owned, stable-address cache (`synthesized_validators`);
    /// every other transient schema is keyed by CONTENT instead
    /// (`transient_validators`).
    sub_validators: RefCell<HashMap<usize, Arc<jsonschema::Validator>>>,
    /// Compiled validators for uncached transient subschemas (schemas whose
    /// storage the repairer does not own or stabilize): keyed by the
    /// schema's serialized CONTENT, never its address (a transient's address
    /// can be reused, so a pointer key could alias one schema's validator
    /// onto another. Identical content is identical validation; a schema
    /// that cannot compile (a non-finite float literal) is never
    /// inserted, and its rejections recompile exactly as before.
    /// The key is `json_repair::dumps`' own serialization of the
    /// internal `Value` (one walk, one string, no intermediate
    /// `serde_json` tree), chosen over the prepared form it was keyed
    /// by before because every consult pays the key's build, and the
    /// raw serialization is a total, near-injective stand-in: the only
    /// values that can share one text are the `Int`/`BigInt` pairs that
    /// denote the same number (and `Missing`, which upstream
    /// normalization never lets arrive, rendering as the empty string),
    /// and `to_serde` maps every such pair to the same `serde_json`
    /// form anyway, so a shared key always means identical validation;
    /// object order is kept, so at worst two spellings of one schema
    /// cache twice; and non-finite floats take spellings no other value
    /// produces.
    transient_validators: RefCell<HashMap<String, Arc<jsonschema::Validator>>>,
    /// Every object node's address inside `self.root`, SORTED: the set
    /// of schema pointers that are stable and unique for the repairer's
    /// lifetime (the tree is owned, never mutated after construction).
    /// This is the soundness gate for the address-keyed `sub_validators`
    /// map above; an address outside the set belongs to a transient
    /// whose lifetime the repairer does not control, and must not be
    /// cached by address. A sorted `Vec` probed by binary search, not a
    /// `HashSet`: the build runs per repair call (SipHash per node, the
    /// reallocation ladder) and the probe runs per subschema consult,
    /// and both are integer work a sort and a handful of compares do
    /// without hashing anything.
    root_addresses: Vec<usize>,
    /// Effective validation draft per root or synthesized schema node. Root
    /// entries inherit the nearest enclosing `$schema`; synthesized entries
    /// inherit from their source schema so direct subschema compilation keeps
    /// the same dialect as whole-root validation.
    effective_drafts: RefCell<HashMap<usize, jsonschema::Draft>>,
    /// Derived wide-object lookup state per root schema node, keyed by the
    /// node's address (the same stable-identity premise as
    /// `sub_validators`, gated through `root_addresses`). Sharing one entry
    /// across containers keeps an array of many objects under one wide item
    /// schema from rebuilding the index per element.
    object_schema_indexes: RefCell<HashMap<usize, Arc<ObjectSchemaIndex>>>,
    /// Synthesized type-union branches per `(root schema node, type kind)`,
    /// reused across values instead of deep-cloning the schema branch every
    /// iteration. Address-keyed only for nodes inside `root_addresses`; a
    /// branch from any other schema is rebuilt fresh and kept outside this
    /// cache.
    synthesized_branches: RefCell<HashMap<usize, HashMap<String, Arc<Value>>>>,
    /// Validators for the cached synthesized branches, keyed by the branch
    /// value's address. Branches are owned by `synthesized_branches` for
    /// the repairer's lifetime, so these addresses stay unique and stable
    /// (never reused across kinds); `None` means the branch has not been
    /// consulted for validation yet.
    synthesized_validators: RefCell<HashMap<usize, Option<Arc<jsonschema::Validator>>>>,
    /// Whether the schema tree declares any normalizable `format`
    /// (date/date-time/time/uuid, computed once): only then does the fast
    /// path pay for the format pre-pass (formats are never asserted by
    /// validation, so these strings would otherwise shortcut past the
    /// normalization hooks as "already valid").
    has_formats: bool,
    /// The deadline clock, armed by `repair()`: the schema alignment phases —
    /// key ladder, union retries, coercion, fill-missing, validation — run
    /// outside the parser's dispatch loop, so they sample the same clock
    /// through their own [`DeadlineMeter`] (an unarmed meter is unbounded).
    deadline: DeadlineMeter,
}

impl SchemaRepairer {
    /// Construct the repairer: the root schema is owned behind a shared
    /// handle (the caller obtains it with [`Self::root_handle`] for the
    /// fast-path and parser calls), diagnostics are recorded only when
    /// asked, and the draft-normalized root validator compiles once up
    /// front (compile failures surface as validation errors with
    /// the compile message: the upstream "evolve lazily, surface late"
    /// shape, without the lazy machinery). The one hard gate is the
    /// fail-closed schema-constraint refusal ([`schema_bigint_refusal`]):
    /// a constrained position carrying an integer beyond the exact-integer range refuses the whole schema up front — laziness
    /// there would mean silent wrong-accepts, the sharp direction — so
    /// every repair call with such a schema raises the pointer-naming
    /// error before any work runs.
    pub(crate) fn new(
        root: Value,
        salvage: bool,
        diagnostics: bool,
        locale: NumericLocale,
    ) -> Result<Self, String> {
        // The fail-closed constraint gate, before anything compiles: it
        // walks the raw root tree once (O(nodes), the same traversal the
        // nesting gate and the address set below each pay), so the refusal
        // is total — not per-compile-site — and every later validator
        // compile (root, subschema, transient) is covered by construction.
        // It runs only on trees inside the nesting cap (deeper ones carry
        // the lazy depth error below, exactly as before: the refusal walk
        // must not move that pinned boundary), which also bounds the
        // walk's own pointer-building to the capped depth.
        let too_deep = schema_nesting(&root, 0) > MAX_SCHEMA_DEPTH;
        if !too_deep {
            schema_bigint_refusal(&root)?;
        }
        // Heap-pin the root before collecting any address: addresses are
        // identity for the address-keyed cache, and moving the repairer
        // into the parser must not move the tree they point into.
        let root = Arc::new(root);
        let draft = declared_draft(root.as_ref(), jsonschema::Draft::default());
        // Upstream's deep-schema failures surface from validation recursion
        // (a 550-deep schema raises RecursionError inside is_valid/validate,
        // never inside repair): gate the schema's own nesting here so the
        // validator carries the normalized error from the start.
        let root_validator = if too_deep {
            Err("Input schema nesting exceeds the supported schema recursion depth.".into())
        } else {
            match prepare_for_validation(root.as_ref(), 0, draft) {
                Ok(schema) => jsonschema::validator_for(&schema).map_err(|err| format!("{err}")),
                Err(message) => Err(message),
            }
        };
        let has_formats = schema_has_formats(root.as_ref(), 0);
        // The root-tree address set (the sub_validators soundness gate):
        // every object node's address, collected iteratively (the tree
        // can be arbitrarily wide; only object nodes can resolve out of
        // resolve_chain as a Schema, so only they need recording), then
        // sorted once; the consult probes it by binary search.
        let mut root_addresses: Vec<usize> = Vec::new();
        let mut effective_drafts = HashMap::new();
        let mut node_stack: Vec<(&Value, jsonschema::Draft)> = vec![(root.as_ref(), draft)];
        while let Some((node, inherited_draft)) = node_stack.pop() {
            match node {
                Value::Object(entries) => {
                    let node_draft = declared_draft(node, inherited_draft);
                    let key = std::ptr::from_ref::<Value>(node) as usize;
                    root_addresses.push(key);
                    effective_drafts.insert(key, node_draft);
                    node_stack.extend(entries.iter().map(|(_, member)| (member, node_draft)));
                }
                Value::Array(items) => {
                    node_stack.extend(items.iter().map(|item| (item, inherited_draft)));
                }
                _ => {}
            }
        }
        root_addresses.sort_unstable();
        Ok(SchemaRepairer {
            root,
            draft,
            salvage,
            locale,
            recorded: RefCell::new(diagnostics.then(Vec::new)),
            root_validator,
            sub_validators: RefCell::new(HashMap::new()),
            transient_validators: RefCell::new(HashMap::new()),
            root_addresses,
            effective_drafts: RefCell::new(effective_drafts),
            object_schema_indexes: RefCell::new(HashMap::new()),
            synthesized_branches: RefCell::new(HashMap::new()),
            synthesized_validators: RefCell::new(HashMap::new()),
            has_formats,
            deadline: DeadlineMeter::default(),
        })
    }

    /// A shared handle to the same owned root tree, for callers that must
    /// hold the root across `&mut self` work on the parser or repairer.
    pub(crate) fn root_handle(&self) -> Arc<Value> {
        Arc::clone(&self.root)
    }

    /// The draft in force at one root or synthesized schema node. Transient
    /// external schemas inherit the repairer's root draft, as before.
    fn effective_draft(&self, schema: &Value) -> jsonschema::Draft {
        let key = std::ptr::from_ref(schema) as usize;
        self.effective_drafts
            .borrow()
            .get(&key)
            .copied()
            .unwrap_or(self.draft)
    }

    /// The object config for one resolved object schema node, borrowing its
    /// fields from the root tree and sharing the derived wide-object index
    /// with every other container parsed under the same node.
    pub(crate) fn object_schema_config<'a>(&self, schema: &'a Value) -> ObjectSchemaConfig<'a> {
        let Value::Object(entries) = schema else {
            return ObjectSchemaConfig::empty();
        };
        let key = std::ptr::from_ref(schema) as usize;
        let index = if self.root_addresses.binary_search(&key).is_ok() {
            let cached = self.object_schema_indexes.borrow().get(&key).cloned();
            match cached {
                Some(index) => index,
                None => {
                    let index = Arc::new(ObjectSchemaIndex::new(entries));
                    let mut cache = self.object_schema_indexes.borrow_mut();
                    Arc::clone(cache.entry(key).or_insert(index))
                }
            }
        } else {
            Arc::new(ObjectSchemaIndex::new(entries))
        };
        object_schema_config_from_entries(entries, index)
    }

    /// The synthesized type-union branch for `schema` narrowed to `kind`,
    /// cached per stable root node so repeated values reuse one branch tree.
    /// Only the seven valid JSON Schema type names are cacheable: caching
    /// unsupported names would retain a deep clone for every bad list member.
    /// Nodes outside `root_addresses` cannot be cached by address (their
    /// storage may be reused), so those rebuild per call as before.
    fn synthesized_branch(&self, schema: &Value, kind: &str) -> Arc<Value> {
        let key = std::ptr::from_ref(schema) as usize;
        if is_supported_schema_type(kind) && self.root_addresses.binary_search(&key).is_ok() {
            if let Some(branch) = self
                .synthesized_branches
                .borrow()
                .get(&key)
                .and_then(|branches| branches.get(kind))
            {
                return Arc::clone(branch);
            }
            let branch = Arc::new(synthesize_branch(schema, kind));
            let branch_key = std::ptr::from_ref(branch.as_ref()) as usize;
            let branch_draft = self.effective_draft(schema);
            self.effective_drafts
                .borrow_mut()
                .insert(branch_key, branch_draft);
            self.synthesized_validators
                .borrow_mut()
                .insert(branch_key, None);
            let mut cache = self.synthesized_branches.borrow_mut();
            let entry = cache
                .entry(key)
                .or_default()
                .entry(kind.to_string())
                .or_insert_with(|| Arc::clone(&branch));
            return Arc::clone(entry);
        }
        Arc::new(synthesize_branch(schema, kind))
    }

    pub(crate) fn is_salvage(&self) -> bool {
        self.salvage
    }

    pub(crate) fn has_formats(&self) -> bool {
        self.has_formats
    }

    /// Arm the deadline with `repair()`'s clock (started at the top of
    /// that call): the schema layer only reads it. The parser's twin
    /// (`Parser::set_deadline`): both sides share `repair()`'s one
    /// `Instant`, so the budget covers the strict fast path, the schema
    /// alignment work and the repair parse together.
    pub(crate) fn set_deadline(&mut self, started: std::time::Instant, ms: f64) {
        // Deliberately no forced read: the schema layer's start is sampled
        // (unlike `Parser::set_deadline`), so a fast-path call that finishes
        // inside 256 sampled checks still returns its completed work past
        // the budget (`test_completed_schema_work_past_the_budget_is_returned`).
        self.deadline.set(started, ms);
    }

    /// The sampled check (the parser's `deadline_expired`).
    #[inline]
    fn deadline_expired(&self) -> bool {
        self.deadline.expired()
    }

    /// Force the next check to read the clock. Call before a check that
    /// gates an expensive unit — a union branch attempt, a ladder sweep —
    /// so at most one such unit runs past an expired budget (the parser's
    /// force-after-O(n)-unit pattern).
    #[inline]
    fn force_deadline_check(&self) {
        self.deadline.force_check();
    }

    /// The phase-boundary check: `Err` carrying the sticky payload once
    /// the budget is exceeded, and on every later call, so the union
    /// loops' per-branch error capture can never swallow an abort.
    #[inline]
    fn check_deadline(&self) -> Result<(), String> {
        self.deadline.check()
    }

    /// Whether this repair records diagnostics (the diagnostics spelling).
    /// The suggest scan consults it to stay zero-cost otherwise.
    fn recording(&self) -> bool {
        self.recorded.borrow().is_some()
    }

    /// Date pre-pass for the strict fast path: walk the parsed value
    /// alongside the schema and normalize date strings in place. The
    /// format keyword is never asserted by validation, so without this
    /// pass every date string would shortcut past the normalization hook
    /// as "already valid". Only string+format nodes move; everything else
    /// passes through untouched (and unrecorded when recording is off).
    pub(crate) fn prenormalize_dates(
        &self,
        value: &mut Value,
        schema: &Value,
        path: &str,
        depth: usize,
    ) {
        if depth > MAX_SCHEMA_DEPTH {
            return;
        }
        // Normalization is advisory (an un-normalized date string stays
        // valid), so like suggest_scan/normalize_keys the deadline only
        // stops the walk early: sample per call so the array/scalar
        // recursions (a per-item jiff parse otherwise) cannot sweep a
        // huge document past an expired budget. (Mutation note: removing
        // this check is masked by normalize_keys' identical sample — the
        // walkers share the call graph — but the bound then loosens from
        // one sample period to one FULL date walk; the tightness pin
        // test_the_date_prenormalize_walk_stops_within_the_budget catches
        // exactly that.)
        if self.deadline_expired() {
            return;
        }
        let resolved = match self.resolve_chain(schema) {
            Ok(Chain::Schema(resolved)) => resolved,
            _ => return,
        };
        // See suggest_scan: allOf is conjunctive guidance, reached like
        // the parent's own; oneOf/anyOf stay fast-path-unreached.
        for member in all_of_members(resolved) {
            self.prenormalize_dates(value, member, path, depth + 1);
        }
        if let Value::Str(text) = value {
            if let Some(format) = schema_format(resolved) {
                if format == "uuid" {
                    if let Some(lower) = normalize_uuid(text) {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Normalized uuid to lowercase".into(),
                            || Some(Value::Str(text.clone())),
                            || Some(Value::Str(lower.clone())),
                            || None,
                        );
                        *value = Value::Str(lower);
                    }
                    return;
                }
                if let Some(date_format) = date_format_of(format) {
                    match normalize_date(text, date_format) {
                        DateOutcome::Normalized(normalized) if normalized != *text => {
                            // The validity gate (normalize_keys' rename
                            // shape): this pass runs on input that may
                            // already validate, so a rewrite the resolved
                            // node refuses must not fire -- the raw
                            // spelling an `enum`/`const` member pins, or
                            // one a `pattern` asserts, would FAIL what
                            // the raw spelling passed ("March 5, 2024"
                            // under enum ["March 5, 2024"]; "13/05/2024"
                            // under ^[0-9]{2}/[0-9]{2}/[0-9]{4}$). The
                            // probe is the node's own constraints on the
                            // PROPOSED spelling (validation never asserts
                            // the format keyword itself), so a
                            // canonicalizing rewrite that LANDS in an
                            // enum still fires (enum ["2024-03-05"]
                            // accepts the normalized spelling it names).
                            if !self.is_valid(&Value::Str(normalized.clone()), resolved) {
                                return;
                            }
                            self.record(
                                "format_date",
                                || path.into(),
                                || format!("Normalized {format} to canonical form"),
                                || Some(Value::Str(text.clone())),
                                || Some(Value::Str(normalized.clone())),
                                || None,
                            );
                            *value = Value::Str(normalized);
                        }
                        DateOutcome::Ambiguous => {
                            self.record(
                                "suggest",
                                || path.into(),
                                || "Ambiguous date: month/day order unclear, left unchanged".into(),
                                || None,
                                || None,
                                || Some("use an unambiguous form like 2024-04-13".into()),
                            );
                        }
                        DateOutcome::Normalized(_) | DateOutcome::Invalid => {}
                    }
                }
            }
            return;
        }
        match value {
            Value::Object(entries) => {
                let config = self.object_schema_config(resolved);
                // Properties first (present keys only: absent keys have no
                // value to normalize). The document side goes through the
                // wide-object index (see EntryIndex): one name lookup per
                // schema property, not one scan per property. The slots are
                // collected so the index borrow ends before the mutation.
                let doc_index = EntryIndex::new(entries);
                let prop_slots: Vec<Option<usize>> = config
                    .properties
                    .iter()
                    .map(|(key, _)| doc_index.slot(entries, key))
                    .collect();
                for ((key, prop), slot) in config.properties.iter().zip(prop_slots) {
                    if let Some(slot) = slot {
                        let key_path = format!("{path}.{key}");
                        self.prenormalize_dates(&mut entries[slot].1, prop, &key_path, depth + 1);
                    }
                }
                // Extras through their pattern/additional schemas.
                for slot in entries.iter_mut() {
                    if config.property(&slot.0).is_some() {
                        continue;
                    }
                    let key_path = format!("{path}.{}", slot.0);
                    let (matched, _) = match config.pattern_properties {
                        Some(patterns) => match_pattern_properties(patterns, &slot.0),
                        None => (Vec::new(), Vec::new()),
                    };
                    if let Some(first) = matched.first().copied() {
                        self.prenormalize_dates(&mut slot.1, first, &key_path, depth + 1);
                    } else if let Some(extra) = config.additional_properties
                        && matches!(extra, Value::Object(_))
                    {
                        self.prenormalize_dates(&mut slot.1, extra, &key_path, depth + 1);
                    }
                }
            }
            Value::Array(items) => {
                let config = array_schema_config(resolved);
                match (config.items_list, config.items_schema) {
                    (Some(tuple), _) => {
                        for (idx, item_schema) in tuple.iter().enumerate() {
                            if let Some(item) = items.get_mut(idx) {
                                self.prenormalize_dates(
                                    item,
                                    item_schema,
                                    &format!("{path}[{idx}]"),
                                    depth + 1,
                                );
                            }
                        }
                    }
                    (None, Some(item_schema)) => {
                        for (idx, item) in items.iter_mut().enumerate() {
                            self.prenormalize_dates(
                                item,
                                item_schema,
                                &format!("{path}[{idx}]"),
                                depth + 1,
                            );
                        }
                    }
                    (None, None) => {}
                }
            }
            _ => {}
        }
    }

    /// Suggest-only scan over a value that already validates: unknown keys
    /// with a confident ladder match are reported as hints, never remapped
    /// (the value is valid as-is, additionalProperties allows them, so
    /// silence would hide probable typos, but rewriting valid input would
    /// break the is_valid contract). The repair path records its own
    /// suggests inline, so this covers exactly the fast-path-valid shape;
    /// it runs only when recording (zero cost otherwise).
    pub(crate) fn suggest_scan(&self, value: &Value, schema: &Value, path: &str, depth: usize) {
        if !self.recording() || depth > MAX_SCHEMA_DEPTH {
            return;
        }
        // The scan is advisory (hints, never rewrites), so the deadline
        // only stops the walk early: sample per call so the scalar/array
        // recursions (which carry no per-key check of their own) cannot
        // sweep a huge document past an expired budget. (Mutation note:
        // unknown keys are covered by key_ladder's forced check; this
        // sample is the only reader for the KNOWN-property recursion walk
        // — its removal is wall-time-visible only, since the scan's
        // soft-stop returns Ok either way; pinned by
        // test_the_suggest_scan_walk_stops_within_the_budget.)
        if self.deadline_expired() {
            return;
        }
        let resolved = match self.resolve_chain(schema) {
            Ok(Chain::Schema(resolved)) => resolved,
            _ => return,
        };
        // allOf members carry conjunctive guidance that applies exactly
        // like the parent's own (pydantic v2 emits this shape for model
        // inheritance). oneOf/anyOf are deliberately not reached here:
        // which branch applies is value-dependent, and the fast path does
        // not guess (upstream's fast path has the same reach: design §9).
        for member in all_of_members(resolved) {
            self.suggest_scan(value, member, path, depth + 1);
        }
        match value {
            Value::Object(entries) => {
                let config = self.object_schema_config(resolved);
                let doc_index = EntryIndex::new(entries);
                let indexed = IndexedEntries::new(entries, &doc_index);
                for (key, raw) in entries {
                    let key_path = format!("{path}.{key}");
                    if let Some(prop) = config.property(key) {
                        self.suggest_scan(raw, prop, &key_path, depth + 1);
                        continue;
                    }
                    let (matched, _) = match config.pattern_properties {
                        Some(patterns) => match_pattern_properties(patterns, key),
                        None => (Vec::new(), Vec::new()),
                    };
                    if let Some(first) = matched.first().copied() {
                        self.suggest_scan(raw, first, &key_path, depth + 1);
                        continue;
                    }
                    match self.key_ladder(key, raw, indexed, &config, path, depth) {
                        Ok(Ladder::Remap(target, _) | Ladder::Suggest(target)) => {
                            self.record(
                                "suggest",
                                || key_path.clone(),
                                || format!("Unknown key '{key}'"),
                                || None,
                                || None,
                                || Some(format!("did you mean '{target}'?")),
                            );
                        }
                        Ok(Ladder::Nothing) => {}
                        // The deadline (the ladder's only error) stops the
                        // suggest-only scan: hints are advisory, and the
                        // fast path's completed answer still returns.
                        Err(_) => return,
                    }
                }
            }
            Value::Array(items) => {
                let config = array_schema_config(resolved);
                match (config.items_list, config.items_schema) {
                    (Some(tuple), _) => {
                        for (idx, item_schema) in tuple.iter().enumerate() {
                            if let Some(item) = items.get(idx) {
                                self.suggest_scan(
                                    item,
                                    item_schema,
                                    &format!("{path}[{idx}]"),
                                    depth + 1,
                                );
                            }
                        }
                    }
                    (None, Some(item_schema)) => {
                        for (idx, item) in items.iter().enumerate() {
                            self.suggest_scan(
                                item,
                                item_schema,
                                &format!("{path}[{idx}]"),
                                depth + 1,
                            );
                        }
                    }
                    (None, None) => {}
                }
            }
            _ => {}
        }
    }

    /// Record one action into the diagnostics log (a no-op when the repair
    /// was constructed with recording off). Every payload argument is a
    /// closure so Rust's eager argument evaluation cannot force the
    /// diagnostic `Value` clones and `format!` strings to be built on the
    /// (default) diagnostics-off path: the closures run only after the
    /// recording check, so recording off pays nothing beyond the call. They
    /// run before the log is borrowed, so a payload may call `record` or
    /// `recording` without tripping the `RefCell`.
    pub(crate) fn record(
        &self,
        action: &str,
        path: impl FnOnce() -> String,
        detail: impl FnOnce() -> String,
        from: impl FnOnce() -> Option<Value>,
        to: impl FnOnce() -> Option<Value>,
        suggestion: impl FnOnce() -> Option<String>,
    ) {
        if !self.recording() {
            return;
        }
        let diagnostic = Diagnostic {
            action: action.into(),
            path: path(),
            detail: detail(),
            from: from(),
            to: to(),
            suggestion: suggestion(),
        };
        if let Some(log) = self.recorded.borrow_mut().as_mut() {
            log.push(diagnostic);
        }
    }

    /// Drain the recorded diagnostics for `repair()`'s return (empty when
    /// recording was off). Takes `&self` like every other method: the
    /// recorder is interior-mutable by design.
    pub(crate) fn take_diagnostics(&self) -> Vec<Diagnostic> {
        self.recorded.borrow_mut().take().unwrap_or_default()
    }

    /// Run a speculative union branch, rolling the diagnostics log back
    /// afterwards: a branch's records describe a candidate, so they are
    /// discarded whether the branch wins or fails.
    fn probe<T, E>(&self, f: impl FnOnce(&Self) -> Result<T, E>) -> Result<T, E> {
        let mark = self.recorded.borrow().as_ref().map_or(0, Vec::len);
        let out = f(self);
        if let Some(log) = self.recorded.borrow_mut().as_mut() {
            log.truncate(mark);
        }
        out
    }

    /// Run a speculative repair with recording enabled when the caller
    /// enabled it, returning both the outcome and the records it produced.
    /// The caller can commit those records later if it reuses the repaired
    /// value, or drop them with the candidate.
    fn probe_capture<T>(&self, f: impl FnOnce(&Self) -> T) -> (T, Vec<Diagnostic>) {
        let recording = self.recording();
        let previous =
            std::mem::replace(&mut *self.recorded.borrow_mut(), recording.then(Vec::new));
        let out = f(self);
        let diagnostics = self.recorded.borrow_mut().take().unwrap_or_default();
        *self.recorded.borrow_mut() = previous;
        (out, diagnostics)
    }

    /// The `$ref` chain walker over this repairer's root tree.
    fn resolve_chain<'a>(&'a self, schema: &'a Value) -> Result<Chain<'a>, String> {
        resolve_chain_in(self.root.as_ref(), schema)
    }

    /// Upstream's `is_object_schema`: the `type` keyword (string or list
    /// form) or the object-shape keywords. `true`/`false`/scalars are not
    /// object schemas (never raises: the chain's `False` is a shape miss).
    pub(crate) fn is_object_schema(&self, schema: &Value) -> bool {
        let resolved = match self.resolve_chain(schema) {
            Ok(Chain::Schema(resolved)) => resolved,
            _ => return false,
        };
        let Value::Object(entries) = resolved else {
            return false;
        };
        if schema_type_allows(entries, "object") {
            return true;
        }
        entries.iter().any(|(k, _)| {
            matches!(
                k.as_str(),
                "properties" | "patternProperties" | "additionalProperties" | "required"
            )
        })
    }

    /// Upstream's `is_array_schema`: the `type` keyword or an `items` key.
    pub(crate) fn is_array_schema(&self, schema: &Value) -> bool {
        let resolved = match self.resolve_chain(schema) {
            Ok(Chain::Schema(resolved)) => resolved,
            _ => return false,
        };
        let Value::Object(entries) = resolved else {
            return false;
        };
        if schema_type_allows(entries, "array") {
            return true;
        }
        entries.iter().any(|(k, _)| k == "items")
    }

    /// Upstream's `repair_value`: apply schema rules to a parsed value:
    /// unions, coercions, containers, fills: then the enum/const tail.
    pub(crate) fn repair_value(
        &self,
        value: Value,
        schema: &Value,
        path: &str,
    ) -> Result<Value, String> {
        self.repair_value_d(RepairInput::Owned(value), schema, path, 0)
    }

    fn repair_value_d(
        &self,
        value: RepairInput<'_>,
        schema: &Value,
        path: &str,
        depth: usize,
    ) -> Result<Value, String> {
        self.check_deadline()?;
        if depth > MAX_SCHEMA_DEPTH {
            return Err(
                "Input schema nesting exceeds the supported schema recursion depth.".into(),
            );
        }
        let resolved = match self.resolve_chain(schema)? {
            Chain::True => return normalize_missing_values_input(value),
            Chain::False => return Err("Schema does not allow any values.".into()),
            Chain::Schema(resolved) => resolved,
        };
        let Value::Object(entries) = resolved else {
            return normalize_missing_values_input(value);
        };
        if entries.is_empty() {
            return normalize_missing_values_input(value);
        }
        if matches!(value.as_value(), Value::Missing) {
            return self.fill_missing(resolved, path, depth);
        }
        if let Some(Value::Array(subs)) = entries.iter().find(|(k, _)| k == "allOf").map(|(_, v)| v)
        {
            if subs.is_empty() {
                return normalize_missing_values_input(value);
            }
            // Sequential fold over the allOf members (upstream passes the
            // repaired value along, no per-branch copies).
            let mut acc = self.repair_value_d(value, &subs[0], path, depth + 1)?;
            for sub in &subs[1..] {
                acc = self.repair_value_d(RepairInput::Owned(acc), sub, path, depth + 1)?;
            }
            return Ok(acc);
        }
        if let Some(subs) = get_array(entries, "oneOf") {
            return self.repair_union(value, subs, path, depth);
        }
        if let Some(subs) = get_array(entries, "anyOf") {
            return self.repair_union(value, subs, path, depth);
        }
        // The expected type: declared, or inferred from the schema's shape
        // when `type` is omitted.
        let declared = entries.iter().find(|(k, _)| k == "type").map(|(_, v)| v);
        let expected: Option<ExpectedType> = match declared {
            Some(Value::Str(name)) => Some(ExpectedType::One(name.clone())),
            Some(Value::Array(names)) => {
                let mut kinds = Vec::with_capacity(names.len());
                for name in names {
                    if let Value::Str(name) = name {
                        kinds.push(name.clone());
                    }
                }
                Some(ExpectedType::Many(kinds))
            }
            _ if self.is_object_schema(resolved) => Some(ExpectedType::One("object".into())),
            _ if self.is_array_schema(resolved) => Some(ExpectedType::One("array".into())),
            _ => None,
        };
        let repaired = match expected {
            Some(ExpectedType::One(name)) if name == "object" => {
                self.repair_object(value, resolved, path, depth)?
            }
            Some(ExpectedType::One(name)) if name == "array" => {
                self.repair_array(value, resolved, path, depth)?
            }
            Some(ExpectedType::One(name)) => self.repair_scalar(value, &name, resolved, path)?,
            Some(ExpectedType::Many(kinds)) => {
                self.repair_type_union(value, &kinds, resolved, path, depth)?
            }
            None => normalize_missing_values_input(value)?,
        };
        self.apply_enum_const(repaired, resolved, path)
    }

    /// Repair one scalar-typed branch without copying a container that
    /// cannot satisfy it; the message matches `coerce_scalar`'s container
    /// arm for each type.
    fn repair_scalar(
        &self,
        value: RepairInput<'_>,
        kind: &str,
        schema: &Value,
        path: &str,
    ) -> Result<Value, String> {
        match value.try_into_scalar() {
            Ok(scalar) => self.coerce_scalar(scalar, kind, schema, path),
            Err(_) => Err(coerce_type_error(kind, path)),
        }
    }

    /// Upstream's `_repair_union` (oneOf/anyOf): the first branch whose
    /// repaired candidate also validates wins. Each branch borrows the
    /// candidate, so losing attempts leave it untouched and cost no copy
    /// beyond the winning branch's own output.
    fn repair_union(
        &self,
        value: RepairInput<'_>,
        subs: &[Value],
        path: &str,
        depth: usize,
    ) -> Result<Value, String> {
        let mut last_error: Option<String> = None;
        for sub in subs {
            // Each branch is one repair + validate unit: force the check
            // so at most one branch runs past an expired budget (a losing
            // branch's attempt error, including a deadline abort from
            // inside the branch, is sticky and re-fires at the next head
            // check).
            self.force_deadline_check();
            self.check_deadline()?;
            // Each branch is speculative: its records describe a
            // candidate that may be discarded, so the probe rolls them
            // back whether the branch wins or loses.
            let attempt = self.probe(|s| {
                s.repair_value_d(
                    RepairInput::Borrowed(value.as_value()),
                    sub,
                    path,
                    depth + 1,
                )
                .and_then(|candidate| s.validate(&candidate, sub).map(|()| candidate))
            });
            match attempt {
                Ok(candidate) => return Ok(candidate),
                Err(message) => last_error = Some(message),
            }
        }
        Err(last_error.unwrap_or_else(|| "No schema matched the value.".into()))
    }

    /// Upstream's `_repair_type_union`: same shape, over synthesized
    /// per-type branches (`{**schema, "type": t}` minus the list).
    fn repair_type_union(
        &self,
        value: RepairInput<'_>,
        kinds: &[String],
        schema: &Value,
        path: &str,
        depth: usize,
    ) -> Result<Value, String> {
        let mut last_error: Option<String> = None;
        for kind in kinds {
            // See repair_union: one branch per check, forced.
            self.force_deadline_check();
            self.check_deadline()?;
            // See repair_union: union branch diagnostics are always rolled back.
            let attempt = self.probe(|s| {
                s.repair_by_type(
                    RepairInput::Borrowed(value.as_value()),
                    kind,
                    schema,
                    path,
                    depth,
                )
                .and_then(|candidate| {
                    // Coercion rejects unsupported kinds before a schema
                    // branch needs to exist. Build or reuse the branch
                    // only for a candidate that can reach validation.
                    let branch = s.synthesized_branch(schema, kind);
                    s.apply_enum_const(candidate, branch.as_ref(), path)
                        .and_then(|candidate| {
                            s.validate(&candidate, branch.as_ref()).map(|()| candidate)
                        })
                })
            });
            match attempt {
                Ok(candidate) => return Ok(candidate),
                Err(message) => last_error = Some(message),
            }
        }
        Err(last_error.unwrap_or_else(|| "No schema type matched the value.".into()))
    }

    fn repair_by_type(
        &self,
        value: RepairInput<'_>,
        kind: &str,
        schema: &Value,
        path: &str,
        depth: usize,
    ) -> Result<Value, String> {
        match kind {
            "array" => self.repair_array(value, schema, path, depth),
            "object" => self.repair_object(value, schema, path, depth),
            _ => self.repair_scalar(value, kind, schema, path),
        }
    }

    /// The repair side of double-serialized containers: a `Str` that parses
    /// (strictly) to the expected container type is unwrapped in both modes;
    /// salvage additionally re-repairs a malformed string through the plain
    /// repair flow and takes the result when it lands the right shape.
    /// `Err` carries only a deadline abort: both the strict parse and the
    /// nested salvage `repair()` sample/inherit this call's clock, and their
    /// expiry stops the outer repair too (every other failure keeps the
    /// original string).
    fn load_json_string_container<'a>(
        &self,
        value: RepairInput<'a>,
        expected: char,
        path: &str,
        unwrap_detail: &str,
        salvage_detail: &str,
    ) -> Result<RepairInput<'a>, String> {
        let Value::Str(text) = value.as_value() else {
            return Ok(value);
        };
        let meter = self.deadline.is_armed().then_some(&self.deadline);
        match loads_strict_with_deadline(text, meter) {
            Ok(parsed)
                if matches!(
                    (expected, &parsed),
                    ('[', Value::Array(_)) | ('{', Value::Object(_))
                ) =>
            {
                self.record(
                    "unwrap_string",
                    || path.into(),
                    || unwrap_detail.into(),
                    || Some(value.as_value().clone()),
                    || Some(parsed.clone()),
                    || None,
                );
                return Ok(RepairInput::Owned(parsed));
            }
            Ok(_) | Err(StrictError::Invalid) => {}
            Err(StrictError::DeadlineExceeded(payload)) => return Err(payload),
        }
        if self.salvage {
            // The nested repair shares this call's clock (deadline_clock):
            // a nested abort means the budget is gone, so it propagates;
            // any other failure means "not a container", the old swallow.
            match repair(
                text,
                &RepairConfig {
                    skip_json_loads: true,
                    deadline_clock: self.deadline.clock(),
                    ..RepairConfig::default()
                },
            ) {
                Ok((repaired, _))
                    if matches!(
                        (expected, &repaired),
                        ('[', Value::Array(_)) | ('{', Value::Object(_))
                    ) =>
                {
                    self.record(
                        "unwrap_string",
                        || path.into(),
                        || salvage_detail.into(),
                        || Some(value.as_value().clone()),
                        || Some(repaired.clone()),
                        || None,
                    );
                    return Ok(RepairInput::Owned(repaired));
                }
                Err(message) if message.starts_with(DEADLINE_TAG) => return Err(message),
                _ => {}
            }
        }
        Ok(value)
    }

    /// Upstream's `_repair_array`: string-container unwrapping, the
    /// non-list wrap, the single/tuple items pipeline, salvage item
    /// dropping, the `minItems` gate: plus the tors-native comma-split
    /// recovery, which wins only when upstream's wrap-singleton does not
    /// validate and the split does (tie: parity's wrap).
    fn repair_array(
        &self,
        value: RepairInput<'_>,
        schema: &Value,
        path: &str,
        depth: usize,
    ) -> Result<Value, String> {
        let value = self.load_json_string_container(
            value,
            '[',
            path,
            "Unwrapped JSON string to array to match schema",
            "Repaired malformed JSON string to array to match schema",
        )?;
        // The items pipeline for one candidate item list, so the split and
        // wrap candidates share the exact same code.
        let pipeline = |items: Vec<RepairInput<'_>>| self.repair_items(items, schema, path, depth);
        match value.into_array_items() {
            Ok(items) => pipeline(items).map(Value::Array),
            Err(other) => {
                let wrapped = pipeline(vec![other.duplicate()]);
                // Tors-native 1b: the value stayed a string (it did not
                // unwrap as a JSON container) and carries commas. If the
                // schema actually guides items and the split validates where
                // upstream's wrap fails, the model meant a list: take the
                // split. When both validate, parity's wrap wins; when
                // neither does, the wrap's error propagates, also parity.
                if let Value::Str(text) = other.as_value()
                    && text.contains(',')
                    && array_is_guided(schema)
                    && let items = comma_parts(text)
                        .into_iter()
                        .map(|part| RepairInput::Owned(Value::Str(part)))
                        .collect::<Vec<_>>()
                    && !items.is_empty()
                    && let Ok(split) = pipeline(items)
                    && wrapped.is_err()
                {
                    self.record(
                        "coerce",
                        || path.into(),
                        || "split comma-separated string to array".into(),
                        || Some(other.as_value().clone()),
                        || Some(Value::Array(split.clone())),
                        || None,
                    );
                    return Ok(Value::Array(split));
                }
                // Upstream logs the wrap; §6.4's diagnostic vocabulary maps
                // it to "wrap_array".
                self.record(
                    "wrap_array",
                    || path.into(),
                    || "Wrapped value in array to match schema".into(),
                    || Some(other.as_value().clone()),
                    || {
                        wrapped
                            .as_ref()
                            .ok()
                            .map(|items| Value::Array(items.clone()))
                    },
                    || None,
                );
                wrapped.map(Value::Array)
            }
        }
    }

    /// The shared items pipeline: single-schema and tuple-form items,
    /// `additionalItems`, salvage dropping, the `minItems` gate.
    fn repair_items(
        &self,
        items: Vec<RepairInput<'_>>,
        schema: &Value,
        path: &str,
        depth: usize,
    ) -> Result<Vec<Value>, String> {
        let config = array_schema_config(schema);
        let mut out = Vec::with_capacity(items.len());
        match (config.items_list, config.items_schema) {
            (Some(tuple), _) => {
                for (idx, item_schema) in tuple.iter().enumerate() {
                    if idx >= items.len() {
                        break;
                    }
                    let item_path = format!("{path}[{idx}]");
                    match self.repair_or_drop(
                        RepairInput::Borrowed(items[idx].as_value()),
                        item_schema,
                        &item_path,
                        depth,
                    ) {
                        ItemFate::Keep(repaired) => out.push(repaired),
                        ItemFate::Drop => {}
                        ItemFate::Fail(message) => return Err(message),
                    }
                }
                let tail = &items[tuple.len().min(items.len())..];
                match config.additional_items {
                    Some(extra) if matches!(extra, Value::Object(_)) => {
                        for (offset, item) in tail.iter().enumerate() {
                            let item_path = format!("{path}[{}]", tuple.len() + offset);
                            match self.repair_or_drop(
                                RepairInput::Borrowed(item.as_value()),
                                extra,
                                &item_path,
                                depth,
                            ) {
                                ItemFate::Keep(repaired) => out.push(repaired),
                                ItemFate::Drop => {}
                                ItemFate::Fail(message) => return Err(message),
                            }
                        }
                    }
                    Some(Value::Bool(true)) | None => {
                        // Upstream extends with the normalized tail when
                        // additionalItems is true or absent (only `false`
                        // drops tuple overflow).
                        out.extend(
                            tail.iter()
                                .map(|item| {
                                    normalize_missing_values_input(RepairInput::Borrowed(
                                        item.as_value(),
                                    ))
                                })
                                .collect::<Result<Vec<_>, _>>()?,
                        );
                    }
                    _ => {
                        for (offset, _) in tail.iter().enumerate() {
                            self.record(
                                "drop_item",
                                || format!("{path}[{}]", tuple.len() + offset),
                                || "Dropped extra array item not covered by schema".into(),
                                || None,
                                || None,
                                || None,
                            );
                        }
                    }
                }
            }
            (None, Some(item_schema)) => {
                for (idx, item) in items.into_iter().enumerate() {
                    let item_path = format!("{path}[{idx}]");
                    match self.repair_or_drop(item, item_schema, &item_path, depth) {
                        ItemFate::Keep(repaired) => out.push(repaired),
                        ItemFate::Drop => {}
                        ItemFate::Fail(message) => return Err(message),
                    }
                }
            }
            (None, None) => {
                out = items
                    .into_iter()
                    .map(normalize_missing_values_input)
                    .collect::<Result<Vec<_>, _>>()?;
            }
        }
        if let Some(min) = min_items(schema)
            && out.len() < min
        {
            return Err(format!("Array at {path} does not meet minItems."));
        }
        Ok(out)
    }

    /// The repair-or-drop primitive for array items: salvage drops failures
    /// (recorded), every other mode propagates them: upstream's exact
    /// rule, with schema-definition errors always propagating.
    fn repair_or_drop(
        &self,
        item: RepairInput<'_>,
        item_schema: &Value,
        item_path: &str,
        depth: usize,
    ) -> ItemFate {
        match self.repair_value_d(item, item_schema, item_path, depth + 1) {
            Ok(repaired) => ItemFate::Keep(repaired),
            Err(message) if self.salvage && !is_schema_definition_error(&message) => {
                self.record(
                    "drop_item",
                    || item_path.into(),
                    || "Dropped invalid array item while salvaging".into(),
                    || None,
                    || None,
                    || None,
                );
                ItemFate::Drop
            }
            Err(message) => ItemFate::Fail(message),
        }
    }

    /// Upstream's `_repair_object`: salvage list-to-object salvage + the
    /// root single-item unwrap, string-container unwrapping, the salvage
    /// required-fills, the required gate, then the object assembly:
    /// restructured in one deliberate way: extra-key resolution (pattern
    /// matches, the normalization ladder, the fuzzy ladder, and the
    /// additionalProperties keeps/drops) runs before the properties pass,
    /// so a remapped typo lands on its property instead of being dropped
    /// while the (absent) property takes a default. For every non-remap
    /// input the observable behavior is upstream's exactly.
    fn repair_object(
        &self,
        mut value: RepairInput<'_>,
        schema: &Value,
        path: &str,
        depth: usize,
    ) -> Result<Value, String> {
        // Salvage list-to-object: upstream tries the positional map first
        // and falls back to the root single-item unwrap when the map
        // refuses (same count required, per-key repair must succeed):
        // the `elif` belongs to the map attempt, not to the shape gate.
        if self.salvage
            && matches!(value.as_value(), Value::Array(_))
            && self.can_map_list_to_object(schema)
        {
            let Value::Array(items) = value.as_value() else {
                unreachable!("the salvage gate checked for an array")
            };
            let replacement =
                if let Some(mapped) = self.map_list_to_object(items, schema, path, depth)? {
                    self.record(
                        "map_array_to_object",
                        || path.into(),
                        || "Mapped array to object by schema property order".into(),
                        || Some(value.as_value().clone()),
                        || Some(Value::Object(mapped.clone())),
                        || None,
                    );
                    Some(Value::Object(mapped))
                } else if path == "$" && items.len() == 1 && matches!(items[0], Value::Object(_)) {
                    let unwrapped = items[0].clone();
                    self.record(
                        "unwrap_root_array",
                        || path.into(),
                        || "Unwrapped single-item root array to object while salvaging".into(),
                        || Some(value.as_value().clone()),
                        || Some(unwrapped.clone()),
                        || None,
                    );
                    Some(unwrapped)
                } else {
                    None
                };
            if let Some(replacement) = replacement {
                value = RepairInput::Owned(replacement);
            }
        }
        let value = self.load_json_string_container(
            value,
            '{',
            path,
            "Unwrapped JSON string to object to match schema",
            "Repaired malformed JSON string to object to match schema",
        )?;
        let mut entries = match value.into_object_entries() {
            Ok(entries) => entries,
            Err(other) => {
                return Err(format!(
                    "Expected object at {path}, got {}.",
                    other.as_value().type_name()
                ));
            }
        };
        let config = self.object_schema_config(schema);
        let required = config.required();
        // The wide-object document index (see EntryIndex): the salvage
        // fills consult it once per required name. A fill appends (the key
        // is absent by the gate just above) at the last slot, so the index
        // tracks that append by hand.
        let mut doc_index = EntryIndex::new(&entries);
        // Salvage required-fills for safe sources only (upstream's
        // _fill_missing_required_for_salvage).
        if self.salvage {
            for key in required {
                if doc_index.slot(&entries, key).is_some() {
                    continue;
                }
                let Some(prop) = config.property(key) else {
                    continue;
                };
                let key_path = format!("{path}.{key}");
                if let Some(filled) = self.salvage_fill(prop, &key_path) {
                    self.record(
                        "fill_required",
                        || key_path.clone(),
                        || "Filled missing required property while salvaging".into(),
                        || None,
                        || Some(filled.clone()),
                        || None,
                    );
                    let slot = entries.len();
                    entries.push((key.clone(), RepairInput::Owned(filled)));
                    doc_index.insert(key, slot);
                }
            }
        }
        // Extra-key resolution first (patterns, normalization ladder,
        // fuzzy ladder, additionalProperties keeps/drops): see the method
        // docs for why this precedes the properties pass. The plan keeps
        // input order so the emission pass below reproduces upstream's
        // value.items() ordering exactly (pattern folds inline with kept
        // extras, at their input positions). Extras move their value input
        // out during planning; a sentinel stays in the slot so key-presence
        // lookups below still see the original key set.
        let mut extras: Vec<(String, RepairInput<'_>, ExtraPlan<'_>)> = Vec::new();
        let entry_count = entries.len();
        let mut remap_repairs: Vec<Option<RepairedRemap>> =
            (0..entry_count).map(|_| None).collect();
        for idx in 0..entry_count {
            if config.property(&entries[idx].0).is_some() {
                continue;
            }
            let key = entries[idx].0.clone();
            let (matched, unsupported) = match config.pattern_properties {
                Some(pp) => match_pattern_properties(pp, &key),
                None => (Vec::new(), Vec::new()),
            };
            for pattern in &unsupported {
                self.record(
                    "suggest",
                    || format!("{path}.{key}"),
                    || format!("Skipped unsupported patternProperties regex '{pattern}'"),
                    || None,
                    || None,
                    || None,
                );
            }
            if !matched.is_empty() {
                let raw =
                    std::mem::replace(&mut entries[idx].1, RepairInput::Owned(Value::Missing));
                extras.push((key, raw, ExtraPlan::Pattern(matched)));
                continue;
            }
            let ladder = {
                let indexed = IndexedEntries::new(&entries, &doc_index);
                let raw = entries[idx].1.as_value();
                self.key_ladder(&key, raw, indexed, &config, path, depth)?
            };
            match ladder {
                Ladder::Remap(target, repaired) => {
                    // The remap renames the entry onto the property. A
                    // successful fold probe carries the repaired value and
                    // its records into the schema-ordered property pass.
                    self.record(
                        "remap_key",
                        || format!("{path}.{key}"),
                        || format!("Remapped unknown key '{key}' to schema property '{target}'"),
                        || Some(Value::Str(key.clone())),
                        || Some(Value::Str(target.clone())),
                        || None,
                    );
                    remap_repairs[idx] = repaired;
                    rename_entry(&mut entries, &mut doc_index, &key, &target);
                }
                Ladder::Suggest(candidate) => {
                    self.record(
                        "suggest",
                        || format!("{path}.{key}"),
                        || format!("Unknown key '{key}'"),
                        || None,
                        || None,
                        || Some(format!("did you mean '{candidate}'?")),
                    );
                    let raw =
                        std::mem::replace(&mut entries[idx].1, RepairInput::Owned(Value::Missing));
                    extras.push((key, raw, extra_plan(&config)));
                }
                Ladder::Nothing => {
                    let raw =
                        std::mem::replace(&mut entries[idx].1, RepairInput::Owned(Value::Missing));
                    extras.push((key, raw, extra_plan(&config)));
                }
            }
        }

        // The required gate, on the renamed set. The renames above changed
        // the key set, so this is a FRESH index (the salvage one predates
        // the rename surgery); the names lookup rides the wide-object
        // index instead of one scan per required name.
        doc_index = EntryIndex::new(&entries);
        let missing: Vec<&String> = required
            .iter()
            .filter(|key| doc_index.slot(&entries, key).is_none())
            .collect();
        if !missing.is_empty() {
            let names: Vec<&str> = missing.iter().map(|s| s.as_str()).collect();
            return Err(format!(
                "Missing required properties at {path}: {}",
                names.join(", ")
            ));
        }
        // The properties pass + pattern-folding + the kept extras. The
        // lookups ride the same fresh index (one name lookup per schema
        // property, not one scan per property); the slots are collected so
        // the lookups end before the (value-independent) repair recursion.
        let prop_slots: Vec<Option<usize>> = config
            .properties
            .iter()
            .map(|(key, _)| doc_index.slot(&entries, key))
            .collect();
        let mut repaired: Vec<(String, Value)> = Vec::new();
        for ((key, prop), slot) in config.properties.iter().zip(prop_slots) {
            let key_path = format!("{path}.{key}");
            if let Some(slot) = slot {
                if let Some(candidate) = remap_repairs[slot].take() {
                    if let Some(log) = self.recorded.borrow_mut().as_mut() {
                        log.extend(candidate.diagnostics);
                    }
                    repaired.push((key.clone(), candidate.value));
                } else {
                    let raw =
                        std::mem::replace(&mut entries[slot].1, RepairInput::Owned(Value::Missing));
                    repaired.push((
                        key.clone(),
                        self.repair_value_d(raw, prop, &key_path, depth + 1)?,
                    ));
                }
            } else if let Some(default) = prop_default(prop)
                && !required.iter().any(|r| r == key)
            {
                let filled = copy_json_value(default, &key_path, "default")?;
                self.record(
                    "insert_default",
                    || key_path.clone(),
                    || "Inserted default value for missing property".into(),
                    || None,
                    || Some(filled.clone()),
                    || None,
                );
                repaired.push((key.clone(), filled));
            }
        }
        // The extras, in input order (upstream's value.items() pass):
        // pattern folds, additionalProperties repairs, keeps, drops.
        for (key, raw, plan) in extras {
            // Key paths are formatted inside the branches that need them so
            // the drop branch stays allocation-free with diagnostics off.
            match plan {
                ExtraPlan::Pattern(matched) => {
                    let key_path = format!("{path}.{key}");
                    let mut current = self.repair_value_d(raw, matched[0], &key_path, depth + 1)?;
                    for extra in matched.iter().skip(1) {
                        current = self.repair_value_d(
                            RepairInput::Owned(current),
                            extra,
                            &key_path,
                            depth + 1,
                        )?;
                    }
                    repaired.push((key, current));
                }
                ExtraPlan::RepairAdditional => {
                    let key_path = format!("{path}.{key}");
                    let Some(extra) = config.additional_properties else {
                        unreachable!("the plan is only built for dict additionalProperties");
                    };
                    let Value::Object(_) = extra else {
                        unreachable!("the plan is only built for dict additionalProperties");
                    };
                    repaired.push((key, self.repair_value_d(raw, extra, &key_path, depth + 1)?));
                }
                ExtraPlan::KeepNormalized => {
                    repaired.push((key, normalize_missing_values_input(raw)?));
                }
                ExtraPlan::Drop => {
                    self.record(
                        "drop_property",
                        || format!("{path}.{key}"),
                        || "Dropped extra property not covered by schema".into(),
                        || Some(raw.into_owned()),
                        || None,
                        || None,
                    );
                }
            }
        }
        if let Some(min) = min_properties(schema)
            && repaired.len() < min
        {
            return Err(format!("Object at {path} does not meet minProperties."));
        }
        Ok(Value::Object(repaired))
    }

    /// The salvage-only safe fill for missing required properties: default
    /// \> const > enum[0] > empty container by shape (with the minItems/
    /// minProperties guards). Upstream returns it as a maybe-tuple; the
    /// Option shape is the same contract (Some only when a safe value
    /// exists).
    fn salvage_fill(&self, prop: &Value, path: &str) -> Option<Value> {
        let resolved = match self.resolve_chain(prop) {
            Ok(Chain::Schema(resolved)) => resolved,
            _ => return None,
        };
        let Value::Object(entries) = resolved else {
            return None;
        };
        if let Some(default) = get(entries, "default") {
            return copy_json_value(default, path, "default").ok();
        }
        if let Some(value) = get(entries, "const") {
            return copy_json_value(value, path, "const").ok();
        }
        if let Some(Value::Array(items)) = get(entries, "enum")
            && !items.is_empty()
        {
            return copy_json_value(&items[0], path, "enum").ok();
        }
        // The fill gate: a `type` that is not a plain string, or no type
        // and no object/array shape to infer from, leaves nothing safe to
        // fill (upstream refuses scalars in salvage too).
        if !matches!(get(entries, "type"), Some(Value::Str(_)))
            && !self.is_object_schema(resolved)
            && !self.is_array_schema(resolved)
        {
            return None;
        }
        if self.is_array_schema(resolved) && get(entries, "minItems").is_none() {
            return Some(Value::Array(vec![]));
        }
        if self.is_object_schema(resolved) && get(entries, "minProperties").is_none() {
            return Some(Value::Object(vec![]));
        }
        None
    }

    /// Whether a list may salvage-map to an object: the schema allows
    /// object, does not allow array. (Upstream's `_can_salvage_list_as_object`.)
    fn can_map_list_to_object(&self, schema: &Value) -> bool {
        self.is_object_schema(schema) && !self.is_array_schema(schema)
    }

    /// Upstream's `_map_list_to_object`: same count as the property list,
    /// each item repaired through its positional property; any failure (or
    /// a count mismatch) means no mapping.
    fn map_list_to_object(
        &self,
        items: &[Value],
        schema: &Value,
        path: &str,
        depth: usize,
    ) -> Result<Option<Vec<(String, Value)>>, String> {
        let Value::Object(entries) = schema else {
            return Ok(None);
        };
        let Some(Value::Object(props)) = entries
            .iter()
            .find(|(k, _)| k == "properties")
            .map(|(_, v)| v)
        else {
            return Ok(None);
        };
        if props.is_empty() || items.len() != props.len() {
            return Ok(None);
        }
        let mut mapped = Vec::with_capacity(props.len());
        for ((key, prop), item) in props.iter().zip(items.iter()) {
            let key_path = format!("{path}.{key}");
            match self.repair_value_d(RepairInput::Borrowed(item), prop, &key_path, depth + 1) {
                Ok(repaired) => mapped.push((key.clone(), repaired)),
                // Upstream's map loop re-raises SchemaDefinitionError and
                // only a plain ValueError counts as "this map will not
                // work"; salvage must not swallow a broken schema either.
                Err(message) if is_schema_definition_error(&message) => return Err(message),
                Err(_) => return Ok(None),
            }
        }
        Ok(Some(mapped))
    }

    /// The two-tier key ladder (tors-native). Tier one is mechanical: the
    /// normalization fold (case + separator style) matching exactly one
    /// property is deterministic confidence, so it remaps whenever the
    /// target is absent: permissive schemas included, because the
    /// un-remapped outcome strands real data on a dead key while the
    /// property takes its default. The rename is kept only when the value
    /// can live under the property (a speculative repair through the
    /// property's schema succeeds): an incompatible value stays on its
    /// original key (upstream's permissive-schema outcome) instead of
    /// turning valid input into a coercion failure. Tier two is a guess
    /// (jaro-winkler), so it remaps only when the alternative is loss or
    /// failure (`additionalProperties: false` would drop the key, or the
    /// property is required and the repair would fail); otherwise it
    /// suggests.
    fn key_ladder<T>(
        &self,
        key: &str,
        raw: &Value,
        entries: IndexedEntries<'_, T>,
        config: &ObjectSchemaConfig<'_>,
        path: &str,
        depth: usize,
    ) -> Result<Ladder, String> {
        self.force_deadline_check();
        self.check_deadline()?;
        let folded = fold_key(key);
        let fold_hits: Vec<&String> = config.fold_hits(&folded);
        if fold_hits.len() == 1 && !entries.contains(fold_hits[0]) {
            let target = fold_hits[0];
            if let Some(prop) = config.property(target) {
                // The probe borrows `raw` so a failed attempt leaves the
                // caller's original value intact for the fallback tiers;
                // nested remaps inside the probe borrow onward rather than
                // cloning each remaining subtree.
                let (candidate, diagnostics) = self.probe_capture(|s| {
                    s.repair_value_d(
                        RepairInput::Borrowed(raw),
                        prop,
                        &format!("{path}.{target}"),
                        depth + 1,
                    )
                });
                if let Ok(value) = candidate {
                    return Ok(Ladder::Remap(
                        target.clone(),
                        Some(RepairedRemap { value, diagnostics }),
                    ));
                }
            }
            // Incompatible value: fall through to the fuzzy tier, which
            // only suggests on permissive schemas.
        }
        // Skip the fuzzy tier when it can neither remap any property nor
        // record a diagnostic hint (the result would be discarded).
        let can_remap_any = matches!(config.additional_properties, Some(Value::Bool(false)))
            || !config.required().is_empty();
        if config.properties.is_empty() || (!can_remap_any && !self.recording()) || key.is_empty() {
            return Ok(Ladder::Nothing);
        }

        // For small schemas (`<= FUZZY_LINEAR_MAX`), scan every property.
        // For wide schemas, consult the lazy bounded signature index so each
        // unknown key evaluates at most `FUZZY_CANDIDATE_CAP` candidates
        // (O(1) per key instead of O(properties) per key), even when no
        // `deadline_ms` was supplied.
        let (candidate_slots, complete_cap_hit): (Option<Vec<FuzzyCandidate>>, bool) =
            if config.properties.len() <= FUZZY_LINEAR_MAX {
                (None, false)
            } else {
                let shortlist = config.fuzzy_candidates(key);
                if shortlist.candidates.is_empty() {
                    return Ok(Ladder::Nothing);
                }
                (Some(shortlist.candidates), shortlist.complete_cap_hit)
            };

        let mut best: Option<(usize, f64, bool)> = None;
        let mut second: Option<f64> = None;
        let mut score_slot = |slot: usize, from_complete_bucket: bool| -> Result<(), String> {
            self.force_deadline_check();
            self.check_deadline()?;
            let prop = &config.properties[slot].0;
            if prop.is_empty() {
                return Ok(());
            }
            // When not recording hints, only TYPO_REMAP_MIN (0.75) matters.
            // Jaro similarity is bounded above by (2 + min_len/max_len)/3;
            // when min_len/max_len <= 0.1, Jaro <= 0.70 (below the 0.70
            // Winkler boost threshold), so Jaro-Winkler can never reach 0.75.
            if !self.recording() {
                let k_bytes = key.len();
                let p_bytes = prop.len();
                if k_bytes.max(p_bytes) > k_bytes.min(p_bytes).saturating_mul(10) {
                    let kc = key.chars().count();
                    let pc = prop.chars().count();
                    if kc.max(pc) >= kc.min(pc).saturating_mul(10) {
                        return Ok(());
                    }
                }
            }
            let remaining_ms = self.remaining_budget_ms();
            let score = match jaro_winkler(key, prop, remaining_ms) {
                Ok(score) => score,
                Err(_) => {
                    self.force_deadline_check();
                    return Err(self.check_deadline().expect_err(
                        "a per-comparison budget expiry implies the shared clock expired",
                    ));
                }
            };
            match best {
                None => best = Some((slot, score, from_complete_bucket)),
                Some((_, top, _)) if score > top => {
                    second = Some(top);
                    best = Some((slot, score, from_complete_bucket));
                }
                Some(_) if second.is_none_or(|runner_up| score > runner_up) => {
                    second = Some(score);
                }
                _ => {}
            }
            Ok(())
        };

        match candidate_slots {
            None => {
                for slot in 0..config.properties.len() {
                    score_slot(slot, true)?;
                }
            }
            Some(candidates) => {
                for candidate in candidates {
                    score_slot(candidate.slot, candidate.from_complete_bucket)?;
                }
            }
        }
        // The post-loop forced read: a budget that expired during the
        // LAST property's comparison must still raise, not answer as a
        // scored sweep (the same last-member masking hole
        // [`Self::closest_enum_member`]'s post-loop check closes).
        self.force_deadline_check();
        self.check_deadline()?;

        let winner = match (best, second) {
            (Some((slot, top, complete)), Some(runner_up))
                if top >= TYPO_REMAP_MIN && top - runner_up > TYPO_REMAP_MARGIN =>
            {
                Some((&config.properties[slot].0, complete))
            }
            // A single evaluated candidate (either a 1-property schema or a
            // unique signature hit) has no runner-up to beat; auto-remap still
            // requires `winner_complete && !complete_cap_hit` below.
            (Some((slot, top, complete)), None) if top >= TYPO_REMAP_MIN => {
                Some((&config.properties[slot].0, complete))
            }
            _ => None,
        };
        if let Some((target, winner_complete)) = winner {
            if winner_complete
                && !complete_cap_hit
                && !entries.contains(target)
                && self.remap_allowed(target, config.required(), config)
            {
                return Ok(Ladder::Remap(target.clone(), None));
            }
            return Ok(Ladder::Suggest(target.clone()));
        }
        // Below the remap bar: still offer the best candidate as a hint.
        if let Some((slot, score, _)) = best
            && score >= SUGGEST_MIN
        {
            return Ok(Ladder::Suggest(config.properties[slot].0.clone()));
        }
        Ok(Ladder::Nothing)
    }

    /// The fuzzy tier's remap gate: upstream would drop the key
    /// (`additionalProperties: false`) or fail the repair outright (the
    /// property is required): only then does a guess beat the default.
    /// (The mechanical fold tier is ungated by design; see `key_ladder`.)
    fn remap_allowed(
        &self,
        target: &str,
        required: &[String],
        config: &ObjectSchemaConfig<'_>,
    ) -> bool {
        matches!(config.additional_properties, Some(Value::Bool(false)))
            || required.iter().any(|name| name == target)
    }

    /// The mechanical key pass for the strict fast path: walk a valid value
    /// alongside the schema and rename fold-matching keys onto their
    /// properties (the deterministic tier only: fuzzy guessing never
    /// rewrites input that already validates). Without this pass, a
    /// permissive schema would shortcut `{"First Name": ...}` as "already
    /// valid" and strand the data on a dead key; with it, the model's
    /// separator/case slop is repaired on every path. A rename is kept
    /// only when the value is valid under the target property, so the
    /// pass can never reduce validity: an incompatible value keeps its
    /// original (valid) key.
    pub(crate) fn normalize_keys(
        &self,
        value: &mut Value,
        schema: &Value,
        path: &str,
        depth: usize,
    ) {
        if depth > MAX_SCHEMA_DEPTH {
            return;
        }
        // Renames are advisory (validity cannot drop), so like suggest_scan
        // the deadline only stops the walk early: sample per call so the
        // array/scalar recursions (unchecked between the per-key loops
        // below) cannot sweep a huge document past an expired budget.
        if self.deadline_expired() {
            return;
        }
        let resolved = match self.resolve_chain(schema) {
            Ok(Chain::Schema(resolved)) => resolved,
            _ => return,
        };
        // See suggest_scan: allOf is conjunctive guidance, reached like
        // the parent's own; oneOf/anyOf stay fast-path-unreached.
        for member in all_of_members(resolved) {
            self.normalize_keys(value, member, path, depth + 1);
        }
        match value {
            Value::Object(entries) => {
                let config = self.object_schema_config(resolved);
                // Collect renames before mutating: the target must be
                // absent both in the original keys and among earlier
                // renames (two slop spellings of one property must not
                // create a duplicate key: first spelling wins, in
                // document order). The value must also be valid under the
                // target property: this pass runs on already-valid input,
                // so a rename that would break validity (an incompatible
                // type) is skipped and the key stays a valid extra,
                // exactly upstream's permissive-schema outcome.
                let mut renames: Vec<(String, String)> = Vec::new();
                let mut renamed_targets: HashSet<String> = HashSet::new();
                // The `taken` gate consults the document's ORIGINAL key set
                // per unknown key: the wide-object index (see EntryIndex),
                // dropped before the rename application below mutates. The
                // value stays borrowed from `entries` throughout this pass;
                // only the rename list outlives the loop.
                let taken_index = EntryIndex::new(entries);
                for (key, raw) in entries.iter() {
                    // Sample the clock per key so a huge object cannot sweep
                    // past an expired budget. On expiry the walk stops early
                    // (renames are advisory); the sticky error surfaces from
                    // the next phase-boundary check.
                    if self.deadline_expired() {
                        return;
                    }
                    if config.property(key).is_some() {
                        continue;
                    }
                    let (matched, _) = match config.pattern_properties {
                        Some(patterns) => match_pattern_properties(patterns, key),
                        None => (Vec::new(), Vec::new()),
                    };
                    if !matched.is_empty() {
                        continue;
                    }
                    let folded = fold_key(key);
                    let hits: Vec<&String> = config.fold_hits(&folded);
                    if hits.len() != 1 {
                        continue;
                    }
                    let target = hits[0];
                    let taken = taken_index.slot(entries, target).is_some()
                        || renamed_targets.contains(target);
                    let compatible = config
                        .property(target)
                        .is_some_and(|prop| self.is_valid(raw, prop));
                    if !taken && compatible {
                        renamed_targets.insert(target.clone());
                        renames.push((key.clone(), target.clone()));
                    }
                }
                // The rename application consults the same original key
                // set: first occurrence, the linear scan's exact answer.
                // Collected first so the index borrow ends before the
                // mutation.
                let rename_slots: Vec<Option<usize>> = renames
                    .iter()
                    .map(|(from, _)| taken_index.slot(entries, from))
                    .collect();
                for ((from, to), slot) in renames.iter().zip(rename_slots) {
                    self.record(
                        "remap_key",
                        || format!("{path}.{from}"),
                        || format!("Remapped unknown key '{from}' to schema property '{to}'"),
                        || Some(Value::Str(from.clone())),
                        || Some(Value::Str(to.clone())),
                        || None,
                    );
                    if let Some(slot) = slot {
                        entries[slot].0 = to.clone();
                    }
                }
                // Recurse through every guided member (properties first,
                // then pattern/additional for the extras that remain). The
                // renames above changed the key set, so this is a FRESH
                // index (a renamed slot answers to its new name now).
                let recursion_index = EntryIndex::new(entries);
                let prop_slots: Vec<Option<usize>> = config
                    .properties
                    .iter()
                    .map(|(key, _)| recursion_index.slot(entries, key))
                    .collect();
                for ((key, prop), slot) in config.properties.iter().zip(prop_slots) {
                    if let Some(slot) = slot {
                        let key_path = format!("{path}.{key}");
                        self.normalize_keys(&mut entries[slot].1, prop, &key_path, depth + 1);
                    }
                }
                for slot in entries.iter_mut() {
                    // See the rename pass: the per-extra-key walk costs
                    // O(properties) lookups; sample the clock. (Mutation
                    // note: provably redundant — the rename pass above
                    // iterates the same entries with strictly more sampled
                    // ticks and returns on expiry, so this loop never runs
                    // past a latched budget. Kept as belt-and-braces.)
                    if self.deadline_expired() {
                        return;
                    }
                    if config.property(&slot.0).is_some() {
                        continue;
                    }
                    let key_path = format!("{path}.{}", slot.0);
                    let (matched, _) = match config.pattern_properties {
                        Some(patterns) => match_pattern_properties(patterns, &slot.0),
                        None => (Vec::new(), Vec::new()),
                    };
                    if let Some(first) = matched.first().copied() {
                        self.normalize_keys(&mut slot.1, first, &key_path, depth + 1);
                    } else if let Some(extra) = config.additional_properties
                        && matches!(extra, Value::Object(_))
                    {
                        self.normalize_keys(&mut slot.1, extra, &key_path, depth + 1);
                    }
                }
            }
            Value::Array(items) => {
                let config = array_schema_config(resolved);
                match (config.items_list, config.items_schema) {
                    (Some(tuple), _) => {
                        for (idx, item_schema) in tuple.iter().enumerate() {
                            if let Some(item) = items.get_mut(idx) {
                                self.normalize_keys(
                                    item,
                                    item_schema,
                                    &format!("{path}[{idx}]"),
                                    depth + 1,
                                );
                            }
                        }
                    }
                    (None, Some(item_schema)) => {
                        for (idx, item) in items.iter_mut().enumerate() {
                            self.normalize_keys(
                                item,
                                item_schema,
                                &format!("{path}[{idx}]"),
                                depth + 1,
                            );
                        }
                    }
                    (None, None) => {}
                }
            }
            _ => {}
        }
    }

    /// Upstream's `_fill_missing`: const > enum[0] > default > type-derived
    /// ("" / 0 / false / [] with the minItems guard / {} with the
    /// minProperties guard / None), type lists first-branch-wins, shape
    /// inference when `type` is omitted.
    fn fill_missing(&self, schema: &Value, path: &str, depth: usize) -> Result<Value, String> {
        // Mutation note: no test catches this check's removal — the caller
        // chain (repair_value_d's entry, the union loop heads) samples
        // within a call or two of every fill, so the exposure is a
        // bounded handful of O(1) fills past expiry. Kept as the tight
        // per-phase bound.
        self.check_deadline()?;
        if depth > MAX_SCHEMA_DEPTH {
            return Err(
                "Input schema nesting exceeds the supported schema recursion depth.".into(),
            );
        }
        let Value::Object(entries) = schema else {
            return Err(format!("Cannot infer missing value at {path}."));
        };
        if let Some(value) = get(entries, "const") {
            self.record(
                "fill",
                || path.into(),
                || "Filled missing value with const".into(),
                || None,
                || Some(value.clone()),
                || None,
            );
            return copy_json_value(value, path, "const");
        }
        if let Some(Value::Array(items)) = get(entries, "enum") {
            if items.is_empty() {
                return Err(format!("Enum at {path} has no values."));
            }
            self.record(
                "fill",
                || path.into(),
                || "Filled missing value with first enum value".into(),
                || None,
                || Some(items[0].clone()),
                || None,
            );
            return copy_json_value(&items[0], path, "enum");
        }
        if let Some(default) = get(entries, "default") {
            self.record(
                "fill",
                || path.into(),
                || "Filled missing value with default".into(),
                || None,
                || Some(default.clone()),
                || None,
            );
            return copy_json_value(default, path, "default");
        }
        if let Some(Value::Array(kinds)) = get(entries, "type") {
            for kind in kinds {
                let Value::Str(kind) = kind else { continue };
                if !is_supported_schema_type(kind) {
                    continue;
                }
                let branch = self.synthesized_branch(schema, kind);
                if let Ok(filled) = self.fill_missing(branch.as_ref(), path, depth + 1) {
                    return Ok(filled);
                }
            }
            return Err(format!("Cannot infer missing value at {path}."));
        }
        let kind: Option<&str> = match get(entries, "type") {
            Some(Value::Str(name)) => Some(name),
            None if self.is_object_schema(schema) => Some("object"),
            None if self.is_array_schema(schema) => Some("array"),
            _ => None,
        };
        let filled = match kind {
            Some("string") => {
                self.record(
                    "fill",
                    || path.into(),
                    || "Filled missing value with empty string".into(),
                    || None,
                    || Some(Value::Str(String::new())),
                    || None,
                );
                Value::Str(String::new())
            }
            Some("integer") | Some("number") => {
                self.record(
                    "fill",
                    || path.into(),
                    || "Filled missing value with 0".into(),
                    || None,
                    || Some(Value::Int(0)),
                    || None,
                );
                Value::Int(0)
            }
            Some("boolean") => {
                self.record(
                    "fill",
                    || path.into(),
                    || "Filled missing value with false".into(),
                    || None,
                    || Some(Value::Bool(false)),
                    || None,
                );
                Value::Bool(false)
            }
            Some("array") => {
                if let Some(Value::Int(min)) = get(entries, "minItems")
                    && *min > 0
                {
                    return Err(format!("Array at {path} requires at least {min} items."));
                }
                self.record(
                    "fill",
                    || path.into(),
                    || "Filled missing value with empty array".into(),
                    || None,
                    || Some(Value::Array(vec![])),
                    || None,
                );
                Value::Array(vec![])
            }
            Some("object") => {
                if let Some(Value::Int(min)) = get(entries, "minProperties")
                    && *min > 0
                {
                    return Err(format!(
                        "Object at {path} requires at least {min} properties."
                    ));
                }
                self.record(
                    "fill",
                    || path.into(),
                    || "Filled missing value with empty object".into(),
                    || None,
                    || Some(Value::Object(vec![])),
                    || None,
                );
                Value::Object(vec![])
            }
            Some("null") => {
                self.record(
                    "fill",
                    || path.into(),
                    || "Filled missing value with null".into(),
                    || None,
                    || Some(Value::Null),
                    || None,
                );
                Value::Null
            }
            _ => return Err(format!("Cannot infer missing value at {path}.")),
        };
        Ok(filled)
    }

    /// Upstream's `_coerce_scalar` with two tors-native tolerances: digit-
    /// group separators in numeric strings, and RFC 3339 date normalization
    /// behind `format: date`/`date-time`.
    fn coerce_scalar(
        &self,
        value: Value,
        kind: &str,
        schema: &Value,
        path: &str,
    ) -> Result<Value, String> {
        // Mutation note: no test catches this check's removal — coerce is
        // entered directly from repair_value_d (entry-checked one sampled
        // step earlier) or as a union branch body (the loop head's force
        // makes the branch's first check the reader), so the exposure is a
        // single coercion past expiry. Kept as the tight per-unit bound.
        self.check_deadline()?;
        match kind {
            "string" => {
                if let Value::Str(text) = &value {
                    // Tors-native format normalizers, behind an explicit
                    // format declaration: date/date-time/time via jiff,
                    // uuid via the shape-gated lowercase pass.
                    if let Some(format) = schema_format(schema) {
                        match format {
                            "uuid" => {
                                if let Some(lower) = normalize_uuid(text) {
                                    self.record(
                                        "coerce",
                                        || path.into(),
                                        || "Normalized uuid to lowercase".into(),
                                        || Some(value.clone()),
                                        || Some(Value::Str(lower.clone())),
                                        || None,
                                    );
                                    return Ok(Value::Str(lower));
                                }
                            }
                            _ => {
                                if let Some(date_format) = date_format_of(format) {
                                    match normalize_date(text, date_format) {
                                        DateOutcome::Normalized(normalized)
                                            if normalized != *text =>
                                        {
                                            // The validity gate (the
                                            // prenormalize_dates arm's
                                            // shape): a rewrite the node's
                                            // own constraints refuse (the
                                            // raw spelling an enum/const
                                            // member pins, or one a
                                            // pattern asserts) must not
                                            // replace a spelling that
                                            // validated. The probe reads
                                            // the node's constraints on the
                                            // PROPOSED spelling, so a
                                            // rewrite that LANDS in an enum
                                            // still fires.
                                            if !self
                                                .is_valid(&Value::Str(normalized.clone()), schema)
                                            {
                                                return Ok(value);
                                            }
                                            self.record(
                                                "format_date",
                                                || path.into(),
                                                || format!("Normalized {format} to canonical form"),
                                                || Some(value.clone()),
                                                || Some(Value::Str(normalized.clone())),
                                                || None,
                                            );
                                            return Ok(Value::Str(normalized));
                                        }
                                        DateOutcome::Ambiguous => {
                                            self.record(
                                                "suggest",
                                                || path.into(),
                                                || {
                                                    "Ambiguous date: month/day order unclear, \
                                                 left unchanged"
                                                        .into()
                                                },
                                                || None,
                                                || None,
                                                || {
                                                    Some(
                                                        "use an unambiguous form like 2024-04-13"
                                                            .into(),
                                                    )
                                                },
                                            );
                                        }
                                        DateOutcome::Normalized(_) | DateOutcome::Invalid => {}
                                    }
                                }
                            }
                        }
                    }
                    return Ok(value);
                }
                match value {
                    Value::Int(n) => {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced number to string".into(),
                            || Some(Value::Int(n)),
                            || Some(Value::Str(n.to_string())),
                            || None,
                        );
                        Ok(Value::Str(n.to_string()))
                    }
                    Value::Float(f) => {
                        let text = py_float_repr(f);
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced number to string".into(),
                            || Some(Value::Float(f)),
                            || Some(Value::Str(text.clone())),
                            || None,
                        );
                        Ok(Value::Str(text))
                    }
                    Value::BigInt(text) => {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced number to string".into(),
                            || Some(Value::BigInt(text.clone())),
                            || Some(Value::Str(text.clone())),
                            || None,
                        );
                        Ok(Value::Str(text))
                    }
                    Value::Str(text) => Ok(Value::Str(text)),
                    _ => Err(coerce_type_error("string", path)),
                }
            }
            "integer" => match value {
                Value::Bool(_) => Err(coerce_type_error("integer", path)),
                Value::Int(_) | Value::BigInt(_) => Ok(value),
                Value::Float(f) => {
                    if let Some(exact) = integral_value(f) {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced number to integer".into(),
                            || Some(Value::Float(f)),
                            || Some(exact.clone()),
                            || None,
                        );
                        return Ok(exact);
                    }
                    Err(coerce_type_error("integer", path))
                }
                Value::Str(text) => self.coerce_numeric_string(&text, true, path, schema),
                _ => Err(coerce_type_error("integer", path)),
            },
            "number" => match value {
                Value::Bool(_) => Err(coerce_type_error("number", path)),
                Value::Int(_) | Value::BigInt(_) | Value::Float(_) => Ok(value),
                Value::Str(text) => self.coerce_numeric_string(&text, false, path, schema),
                _ => Err(coerce_type_error("number", path)),
            },
            "boolean" => {
                if let Value::Bool(_) = value {
                    return Ok(value);
                }
                if let Value::Str(text) = &value {
                    let lowered = text.to_lowercase();
                    if matches!(lowered.as_str(), "true" | "yes" | "y" | "on" | "1") {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced string to boolean".into(),
                            move || Some(value),
                            || Some(Value::Bool(true)),
                            || None,
                        );
                        return Ok(Value::Bool(true));
                    }
                    if matches!(lowered.as_str(), "false" | "no" | "n" | "off" | "0") {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced string to boolean".into(),
                            move || Some(value),
                            || Some(Value::Bool(false)),
                            || None,
                        );
                        return Ok(Value::Bool(false));
                    }
                    return Err(coerce_type_error("boolean", path));
                }
                // Int/Float in (0, 1): upstream compares Python-equality to
                // 0 and 1 (so 1.0 counts, 1.5 does not).
                if let Some(number) = as_number(&value) {
                    if number == 0.0 {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced number to boolean".into(),
                            move || Some(value),
                            || Some(Value::Bool(false)),
                            || None,
                        );
                        return Ok(Value::Bool(false));
                    }
                    if number == 1.0 {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced number to boolean".into(),
                            move || Some(value),
                            || Some(Value::Bool(true)),
                            || None,
                        );
                        return Ok(Value::Bool(true));
                    }
                    return Err(coerce_type_error("boolean", path));
                }
                Err(coerce_type_error("boolean", path))
            }
            "null" => {
                if let Value::Null = value {
                    Ok(value)
                } else {
                    Err(coerce_type_error("null", path))
                }
            }
            // Upstream's SchemaDefinitionError subclasses ValueError, so it
            // surfaces through the same channel.
            _ => Err(coerce_type_error(kind, path)),
        }
    }

    /// The shared string-to-numeric coercion ladder for the integer and
    /// number arms: one typed helper instead of two duplicated tails.
    /// Tier 1: the whole string is the number. Tier 2: the string minus
    /// unambiguous noise (underscores, script forms, and, with a known
    /// locale, the locale's own separators normalized onto `.`/`,`).
    /// Tier 3: exactly one number token in the prose, percent suffixes
    /// coercing as fractions. Every tier records its action; the refusal
    /// that reaches the caller carries the retry-able reason (the error
    /// is designed to be fed back to the model: what failed, where, and
    /// the disambiguation knob that would fix it).
    fn coerce_numeric_string(
        &self,
        text: &str,
        integral: bool,
        path: &str,
        schema: &Value,
    ) -> Result<Value, String> {
        let expected = if integral { "integer" } else { "number" };
        let reject = || format!("Expected {expected} at {path}.");
        // Tier 1: the whole string (Python's int()/float() accept
        // surrounding whitespace, so parse the trimmed text).
        let trimmed = text.trim();
        if integral {
            if let Some(v) = parse_exact_integer(trimmed) {
                self.record(
                    "coerce",
                    || path.into(),
                    || "Coerced string to integer".into(),
                    || Some(Value::Str(text.into())),
                    || Some(v.clone()),
                    || None,
                );
                return Ok(v);
            }
        } else if let Ok(number) = trimmed.parse::<f64>() {
            self.record(
                "coerce",
                || path.into(),
                || "Coerced string to number".into(),
                || Some(Value::Str(text.into())),
                || Some(Value::Float(number)),
                || None,
            );
            return Ok(Value::Float(number));
        }
        if integral
            && let Ok(number) = trimmed.parse::<f64>()
            && let Some(exact) = integral_value(number)
        {
            self.record(
                "coerce",
                || path.into(),
                || "Coerced number to integer".into(),
                || Some(Value::Str(text.into())),
                || Some(exact.clone()),
                || None,
            );
            return Ok(exact);
        }
        // Tier 2: unambiguous noise stripped (a known locale's separators
        // normalize here, making "1,234" German 1.234 / English 1234 by
        // data).
        let noiseless = match self.locale {
            NumericLocale::Known(spec) => normalize_locale(text, &spec),
            NumericLocale::Auto => normalize_script(text),
        };
        if noiseless != text {
            if integral && let Some(v) = parse_exact_integer(&noiseless) {
                self.record(
                    "coerce",
                    || path.into(),
                    || "Coerced string to integer (normalized separators and digit groups)".into(),
                    || Some(Value::Str(text.into())),
                    || Some(v.clone()),
                    || None,
                );
                return Ok(v);
            }
            if let Ok(number) = noiseless.parse::<f64>() {
                if !integral {
                    self.record(
                        "coerce",
                        || path.into(),
                        || {
                            "Coerced string to number (normalized separators and digit groups)"
                                .into()
                        },
                        || Some(Value::Str(text.into())),
                        || Some(Value::Float(number)),
                        || None,
                    );
                    return Ok(Value::Float(number));
                }
                match integral_value(number) {
                    Some(exact) => {
                        self.record(
                            "coerce",
                            || path.into(),
                            || "Coerced number to integer".into(),
                            || Some(Value::Str(text.into())),
                            || Some(exact.clone()),
                            || None,
                        );
                        return Ok(exact);
                    }
                    None => return Err(reject()),
                }
            }
        }
        // Tier 3: exactly one number token; a percent suffix is read by the
        // declared type: number fields hold the fraction ("50%" -> 0.5),
        // integer fields hold the percent count ("50%" -> 50, the
        // progress-integer convention), and plain tokens keep the declared
        // type's spelling (an integer field gets the integer, a number
        // field the float: Python's int()/float() typing).
        if let Some(found) = extract_single_number(text, self.locale) {
            if !found.percent
                && integral
                && let Some(v) = parse_exact_integer(&found.token)
            {
                self.record(
                    "coerce",
                    || path.into(),
                    || "Extracted the single number from a string value".into(),
                    || Some(Value::Str(text.into())),
                    || Some(v.clone()),
                    || None,
                );
                return Ok(v);
            }
            if let Ok(number) = found.token.parse::<f64>() {
                let (value, detail) = if found.percent {
                    if integral {
                        (
                            number,
                            "Extracted the single number from a string value (percent as integer)",
                        )
                    } else {
                        (
                            number / 100.0,
                            "Extracted the single number from a string value (percent as fraction)",
                        )
                    }
                } else {
                    (number, "Extracted the single number from a string value")
                };
                if !integral {
                    self.record(
                        "coerce",
                        || path.into(),
                        || detail.into(),
                        || Some(Value::Str(text.into())),
                        || Some(Value::Float(value)),
                        || None,
                    );
                    return Ok(Value::Float(value));
                }
                if let Some(exact) = integral_value(value) {
                    self.record(
                        "coerce",
                        || path.into(),
                        || detail.into(),
                        || Some(Value::Str(text.into())),
                        || Some(exact.clone()),
                        || None,
                    );
                    return Ok(exact);
                }
                return Err(reject());
            }
        }
        // Tier 4 (Auto only): the ambiguous shapes the strict grammar
        // refuses. Assume en-US: the convention LLM output overwhelmingly
        // follows, but let the schema check the assumption first: both
        // separator readings are extracted, parsed under the declared
        // type, and validated against the property schema; a reading the
        // type or schema rejects is not a candidate. One survivor is the
        // deterministic answer; two survivors take the US reading with a
        // disclosure diagnostic naming the discarded reading's locale (the
        // assumption is never silent, and `locale=` always overrides it).
        if matches!(self.locale, NumericLocale::Auto) && text.chars().any(|c| c.is_ascii_digit()) {
            let mut candidates: Vec<(Value, &'static str)> = Vec::new();
            // Whether any grammar saw exactly one separated number token
            // whose readings the declared type rejected: the only inputs
            // where the locale knob could change the outcome (and so the
            // only ones the refusal suffix names it for).
            let mut separated_token_seen = false;
            for (spec, label) in [(LocaleSpec::DOT_COMMA, "en-US"), (EU_MIRROR, "de-DE")] {
                if let Some(found) = extract_single_number(text, NumericLocale::Known(spec)) {
                    match parse_extracted(&found, integral) {
                        Some(value) => candidates.push((value, label)),
                        None => separated_token_seen = true,
                    }
                }
            }
            candidates.dedup_by(|a, b| a.0.py_eq(&b.0));
            match candidates.len() {
                1 => {
                    let (value, _) = candidates.pop().expect("len checked");
                    self.record(
                        "coerce",
                        || path.into(),
                        || "Disambiguated an ambiguous numeric format by the declared type".into(),
                        || Some(Value::Str(text.into())),
                        || Some(value.clone()),
                        || None,
                    );
                    return Ok(value);
                }
                2 => {
                    // The schema gets the deciding vote when it has one.
                    let valid: Vec<bool> = candidates
                        .iter()
                        .map(|(value, _)| self.is_valid(value, schema))
                        .collect();
                    let winner = match valid[..] {
                        [true, false] => Some(0),
                        [false, true] => Some(1),
                        _ => None,
                    };
                    let (value, discarded) = match winner {
                        Some(idx) => {
                            let winner = candidates.swap_remove(idx);
                            let discarded = candidates.pop().expect("two candidates");
                            (winner, discarded)
                        }
                        // Both (or neither) validate: the en-US assumption
                        // wins, disclosed with the override that would
                        // produce the other reading.
                        None => {
                            let winner = candidates.remove(0);
                            let discarded = candidates.pop().expect("two candidates");
                            (winner, discarded)
                        }
                    };
                    let detail = if winner.is_some() {
                        "Disambiguated an ambiguous numeric format against the schema"
                    } else {
                        "Assumed en-US separators for an ambiguous numeric format"
                    };
                    self.record(
                        "coerce",
                        || path.into(),
                        || detail.into(),
                        || Some(Value::Str(text.into())),
                        || Some(value.0.clone()),
                        || None,
                    );
                    if winner.is_none() {
                        self.record(
                            "suggest",
                            || path.into(),
                            || {
                                "Ambiguous numeric format assumed en-US; pass locale= to override"
                                    .into()
                            },
                            || None,
                            || None,
                            || Some(format!("locale='{}'", discarded.1)),
                        );
                    }
                    return Ok(value.0);
                }
                _ => {
                    if separated_token_seen {
                        // The retry-able refusal: a single separated number
                        // exists but its readings all failed the declared
                        // type, so the message names the knob.
                        return Err(format!(
                            "Expected {expected} at {path}. (string value could not be coerced: \
                             ambiguous numeric format — pass locale='en-US' or 'de-DE' (or a \
                             {{'decimal': ..., 'grouping': ...}} dict) if you know the separator \
                             convention)"
                        ));
                    }
                }
            }
        }
        Err(reject())
    }

    /// Upstream's `_apply_enum_const`: const is strict equality; enum is
    /// membership (Python `==` via `py_eq`, so `1` satisfies `enum:
    /// [1.0]`, upstream's real semantics). The tors-native "did you mean"
    /// suffix fires on enum misses against string members.
    fn apply_enum_const(&self, value: Value, schema: &Value, path: &str) -> Result<Value, String> {
        let Value::Object(entries) = schema else {
            return Ok(value);
        };
        if let Some(expected) = get(entries, "const")
            && !value.py_eq(expected)
        {
            return Err(format!("Value at {path} does not match const."));
        }
        if let Some(Value::Array(members)) = get(entries, "enum") {
            if members.iter().any(|member| value.py_eq(member)) {
                return Ok(value);
            }
            let hint = self.closest_enum_member(&value, members)?;
            if let Some(hint) = hint {
                self.record(
                    "suggest",
                    || path.into(),
                    || format!("Value at {path} does not match enum"),
                    || None,
                    || None,
                    || Some(format!("did you mean '{hint}'?")),
                );
                return Err(format!(
                    "Value at {path} does not match enum. Did you mean '{hint}'?"
                ));
            }
            return Err(format!("Value at {path} does not match enum."));
        }
        Ok(value)
    }
}

// ============================================================
// Validation glue: the Value <-> serde_json boundary and the
// jsonschema-crate validators (upstream's Python-jsonschema delegation).
// ============================================================

#[cfg(test)]
thread_local! {
    static TRANSIENT_CONSULTS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    static SYNTHESIZED_BRANCH_BUILDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn transient_consult_count() -> usize {
    TRANSIENT_CONSULTS.with(std::cell::Cell::get)
}

#[cfg(test)]
pub(crate) fn reset_transient_consult_count() {
    TRANSIENT_CONSULTS.with(|count| count.set(0));
}

#[cfg(test)]
fn synthesized_branch_build_count() -> usize {
    SYNTHESIZED_BRANCH_BUILDS.with(std::cell::Cell::get)
}

#[cfg(test)]
fn reset_synthesized_branch_build_count() {
    SYNTHESIZED_BRANCH_BUILDS.with(|count| count.set(0));
}

impl SchemaRepairer {
    /// Validate one instance against one (sub)schema. The resolved schema
    /// that is the root rides the precompiled root validator; every other
    /// subschema rides the cached validator compiled inside the root's
    /// `#/...` scope wrapper.
    /// Non-finite numbers reject (the boundary cannot represent them);
    /// compile failures surface their message. The final error carries the
    /// instance path: the "why and where" reasoning over upstream's bare
    /// message.
    ///
    /// The crate call is an opaque unit whose cost is schema-shape-driven
    /// (a wide failing `anyOf`/`oneOf` constructs one `ValidationError` per
    /// branch, cloning the instance into each: measured 6.4s for 5000
    /// branches x a 2MB string, where the crate's boolean `is_valid` is
    /// ~0ms). So this is a force point: the clock is ALWAYS read before the
    /// call, keeping at most one validation unit past an expired budget.
    pub(crate) fn validate(&self, value: &Value, schema: &Value) -> Result<(), String> {
        // Mutation note: no test catches this force's removal — any expiry
        // that matters latches earlier (the walkers' samples, the parser's
        // sampled dispatch, the union loop heads all sit between the last
        // clock read and here), so the forced read only tightens a
        // microseconds-wide window. Kept because the crate call it gates
        // is the most expensive opaque unit in the layer.
        self.force_deadline_check();
        self.check_deadline()?;
        match self.resolve_chain(schema) {
            Ok(Chain::True) => Ok(()),
            Ok(Chain::False) => Err("Schema does not allow any values.".into()),
            Ok(Chain::Schema(resolved)) => {
                let instance = to_serde(value, 0)?;
                let owned;
                let validator = if std::ptr::eq(resolved, self.root.as_ref()) {
                    match &self.root_validator {
                        Ok(compiled) => compiled,
                        Err(message) => return Err(message.clone()),
                    }
                } else {
                    owned = self.compiled_validator_for(resolved)?;
                    &owned
                };
                validator
                    .validate(&instance)
                    .map_err(|err| validation_message(&err))
            }
            Err(message) => Err(message),
        }
    }

    /// The `is_valid` twin: compile problems and non-finite instances read
    /// as invalid, never as errors (upstream's boolean gate).
    ///
    /// This rides the crate's BOOLEAN `is_valid`, not `validate().is_ok()`:
    /// on a failing wide union the error-carrying call constructs one
    /// `ValidationError` per branch with the instance cloned into each
    /// (measured 6.4s for 5000 branches x a 2MB instance; the boolean call
    /// is ~0ms). The fast path's validity gate runs on every call, so that
    /// difference is the difference between bounded and unbounded.
    pub(crate) fn is_valid(&self, value: &Value, schema: &Value) -> bool {
        if self.deadline_expired() {
            return false;
        }
        match self.resolve_chain(schema) {
            Ok(Chain::True) => true,
            Ok(Chain::False) => false,
            Ok(Chain::Schema(resolved)) => {
                let Ok(instance) = to_serde(value, 0) else {
                    return false;
                };
                let owned;
                let validator = if std::ptr::eq(resolved, self.root.as_ref()) {
                    match &self.root_validator {
                        Ok(compiled) => compiled,
                        Err(_) => return false,
                    }
                } else {
                    owned = match self.compiled_validator_for(resolved) {
                        Ok(compiled) => compiled,
                        Err(_) => return false,
                    };
                    &owned
                };
                validator.is_valid(&instance)
            }
            Err(_) => false,
        }
    }

    /// The compiled validator for one non-root resolved (sub)schema, over
    /// three cache lanes. An address INSIDE the root tree is stable and
    /// unique for the repairer's lifetime (the tree is owned, never
    /// mutated after construction), so the address-keyed `sub_validators`
    /// map applies. A cached synthesized type-union branch is owned for the
    /// repairer's lifetime too, so its distinct address uses
    /// `synthesized_validators`; branches of different kinds never alias
    /// each other's validators. Any other address is a TRANSIENT whose
    /// storage the repairer does not own: a pointer key could alias a later
    /// schema onto an earlier one's validator, so those are keyed by
    /// serialized CONTENT instead: identical content is identical
    /// validation, and a reused address can never alias. A schema that
    /// cannot compile (a non-finite float literal in a schema dict) is never
    /// inserted under its key, so its rejections recompile through the same
    /// `compile_sub` every subschema used before the caches existed.
    fn compiled_validator_for(
        &self,
        resolved: &Value,
    ) -> Result<Arc<jsonschema::Validator>, String> {
        let key = std::ptr::from_ref(resolved) as usize;
        if self.root_addresses.binary_search(&key).is_ok() {
            // The borrow is taken as a STATEMENT, not in the match
            // scrutinee: a scrutinee temporary lives for the whole match,
            // and the miss arm's `borrow_mut` below would panic
            // ("RefCell already borrowed").
            let cached = self.sub_validators.borrow().get(&key).cloned();
            return Ok(match cached {
                Some(cached) => cached,
                None => {
                    let compiled = Arc::new(self.compile_sub(resolved)?);
                    self.sub_validators
                        .borrow_mut()
                        .insert(key, Arc::clone(&compiled));
                    compiled
                }
            });
        }
        // A cached synthesized union branch owns its value for the
        // repairer's lifetime, so its address is a stable identity and the
        // validator is reused across values without re-serializing it.
        // Branches for different kinds are distinct allocations, so their
        // validators never alias.
        let synthesized = self.synthesized_validators.borrow().get(&key).cloned();
        if let Some(cached) = synthesized {
            return match cached {
                Some(validator) => Ok(validator),
                None => {
                    let compiled = Arc::new(self.compile_sub(resolved)?);
                    self.synthesized_validators
                        .borrow_mut()
                        .insert(key, Some(Arc::clone(&compiled)));
                    Ok(compiled)
                }
            };
        }
        // The transient lane's key: `dumps`' serialization of the raw
        // schema (see `transient_validators` for why the raw form is a
        // sound stand-in for the prepared one, and why it is built
        // here: every consult pays it, and one walk with no
        // intermediate tree is the cheap spelling). Total, unlike the
        // prepared serialization: a non-finite float literal keys like
        // any other schema, its `compile_sub` still fails, and nothing
        // is ever inserted under a failed compile's key.
        #[cfg(test)]
        TRANSIENT_CONSULTS.with(|count| count.set(count.get() + 1));
        let content = dumps(resolved, true);
        // Statement-then-match: see the sub_validators arm above.
        let cached = self.transient_validators.borrow().get(&content).cloned();
        Ok(match cached {
            Some(cached) => cached,
            None => {
                let compiled = Arc::new(self.compile_sub(resolved)?);
                self.transient_validators
                    .borrow_mut()
                    .insert(content, Arc::clone(&compiled));
                compiled
            }
        })
    }

    /// Upstream's `root_validator.evolve(schema=...)` equivalent: compile a
    /// subschema standalone with its enclosing resource's effective `$schema`
    /// and the root's `$defs` (and draft-07 `definitions`), so draft-specific
    /// keywords keep their dialect and `#/...` refs keep root scope.
    fn compile_sub(&self, branch: &Value) -> Result<jsonschema::Validator, String> {
        let branch_draft = self.effective_draft(branch);
        let mut map = Map::new();
        if let Value::Object(root_entries) = self.root.as_ref() {
            if let Some(declared) = get(root_entries, "$schema") {
                map.insert(
                    "$schema".into(),
                    prepare_for_validation(declared, 0, self.draft)?,
                );
            }
            if let Some(defs) = get(root_entries, "$defs") {
                map.insert("$defs".into(), prepare_for_validation(defs, 0, self.draft)?);
            }
            if let Some(defs) = get(root_entries, "definitions") {
                map.insert(
                    "definitions".into(),
                    prepare_for_validation(defs, 0, self.draft)?,
                );
            }
        }
        let mut prepared_branch = prepare_for_validation(branch, 0, branch_draft)?;
        if branch_draft != self.draft
            && let serde_json::Value::Object(branch_map) = &mut prepared_branch
            && !branch_map.contains_key("$schema")
            && let Some(uri) = schema_uri_for_draft(branch_draft)
        {
            // A nested `$schema` switches the validator's dialect without
            // changing the base URI, so root-scope `#/...` references keep
            // resolving against the wrapper's definitions.
            branch_map.insert("$schema".into(), serde_json::Value::String(uri.into()));
        }
        map.insert(
            "allOf".into(),
            serde_json::Value::Array(vec![prepared_branch]),
        );
        jsonschema::validator_for(&serde_json::Value::Object(map)).map_err(|err| format!("{err}"))
    }
}

/// The enriched failure message: the crate's message plus the instance
/// path (empty for root-level failures), so callers see what failed where.
fn validation_message(err: &jsonschema::ValidationError<'_>) -> String {
    let message = format!("{err}");
    let location = err.instance_path().to_string();
    if location.is_empty() {
        message
    } else {
        format!("{message} (at {location})")
    }
}

impl SchemaRepairer {
    /// Closest string enum member by jaro-winkler at the report-only bar, or
    /// nothing (never auto-remap: an enum miss is the caller's data to fix,
    /// the suggestion is the help). A `SchemaRepairer` method rather than a
    /// free function because the suggestion loop checks the deadline: it
    /// scores every member, so a wide enum of long members would otherwise
    /// run past an armed `deadline_ms`. Both axes are bounded here, the same
    /// two the repair paths' own fuzzy scans bound:
    ///
    /// * per member, a FORCED clock read (`check_deadline`): the sampled
    ///   check would read only every 256th member, and falling out of the
    ///   loop on expiry would return `Ok(None)` — a silent None suggestion
    ///   on an expired clock MASKS the timeout (the caller sees "does not
    ///   match enum" and blames the data, not the budget). An expired clock
    ///   raises the sticky `DEADLINE_TAG` payload instead, the same
    ///   `TimeoutError` translation every other phase's abort uses, whether
    ///   the budget expired before the enum or mid-enum (the pre-loop
    ///   membership scan above is short, but the forced check makes the
    ///   ordering irrelevant: both orderings raise).
    /// * per comparison, the clock's REMAINING budget passed into
    ///   `jaro_winkler` (replacing the `None`): bounds the one very long
    ///   member too — a single 10^6-char member materializes its chars and
    ///   scans them only while its slice of the budget lasts. The budget
    ///   never fires short of real expiry (it is the shared clock's own
    ///   remaining time, so a healthy enum is byte-for-byte the suggestion
    ///   the unbounded walk gave), and a comparison that trips it means the
    ///   shared clock expired mid-member: the sticky payload is raised, and
    ///   the score is never silently read as 0.0.
    fn closest_enum_member(
        &self,
        value: &Value,
        members: &[Value],
    ) -> Result<Option<String>, String> {
        let Value::Str(text) = value else {
            return Ok(None);
        };
        let mut best: Option<(&str, f64)> = None;
        for member in members {
            // The forced per-member read: an expired budget raises, never
            // falls through to a silent None (see the doc comment).
            self.force_deadline_check();
            self.check_deadline()?;
            let Value::Str(candidate) = member else {
                continue;
            };
            let remaining_ms = self.remaining_budget_ms();
            let score = match jaro_winkler(text, candidate, remaining_ms) {
                Ok(score) => score,
                Err(_) => {
                    // The per-comparison budget only trips on real expiry of
                    // the shared clock (it IS the clock's remaining time), so
                    // this is a deadline abort: raise the sticky payload the
                    // boundary translates to TimeoutError. The fallback arm
                    // is unreachable (a budget expiry implies the shared
                    // clock expired; `check_deadline` latches before
                    // returning).
                    self.force_deadline_check();
                    return Err(self.check_deadline().expect_err(
                        "a per-comparison budget expiry implies the shared clock expired",
                    ));
                }
            };
            if best.is_none_or(|(_, top)| score > top) {
                best = Some((candidate, score));
            }
        }
        // The post-loop check: a budget that expired during the LAST
        // member's comparison must still raise. Without it, a final
        // comparison that consumed the budget mid-scan answered as a
        // silent miss — measured: one 10^6-char member whose window scan
        // finished 0.1ms past a 5ms budget came back as the plain "does
        // not match enum" (the timeout, masked — the same masking the
        // per-member check prevents between members; this prevents it
        // after the last one).
        self.force_deadline_check();
        self.check_deadline()?;
        Ok(best
            .and_then(|(candidate, score)| (score >= SUGGEST_MIN).then(|| candidate.to_string())))
    }

    /// The armed clock's remaining budget, the per-comparison ceiling
    /// [`Self::closest_enum_member`] hands `jaro_winkler`: the deadline's
    /// total budget minus the elapsed wall, in the same milliseconds the
    /// budget was armed with. `None` when the clock is unarmed (the
    /// unbounded walk, the pre-fix behavior exactly); the value can be
    /// negative only microseconds before a forced check raises, and a
    /// negative budget expires on the comparison's first internal check.
    fn remaining_budget_ms(&self) -> Option<f64> {
        self.deadline
            .clock()
            .map(|(started, ms)| ms - started.elapsed().as_secs_f64() * 1000.0)
    }
}

/// Upstream's `_copy_json_value` for defaults/consts/enum members: deep
/// copy of real JSON; anything else (only the `Missing` sentinel can reach
/// here in this typed tree) is a schema-authoring error.
fn copy_json_value(value: &Value, path: &str, label: &str) -> Result<Value, String> {
    match value {
        Value::Null
        | Value::Bool(_)
        | Value::Int(_)
        | Value::BigInt(_)
        | Value::Float(_)
        | Value::Str(_) => Ok(value.clone()),
        Value::Array(items) => items
            .iter()
            .enumerate()
            .map(|(idx, item)| copy_json_value(item, &format!("{path}[{idx}]"), label))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(entries) => entries
            .iter()
            .map(|(key, item)| {
                copy_json_value(item, &format!("{path}.{key}"), label)
                    .map(|copied| (key.clone(), copied))
            })
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Object),
        Value::Missing => {
            let mut chars = label.chars();
            let title = match chars.next() {
                Some(first) => format!("{}{}", first.to_uppercase(), chars.as_str()),
                None => String::new(),
            };
            Err(format!("{title} value at {path} is not JSON compatible."))
        }
    }
}

/// The no-constraints schema spelling (Python's `None` slot): shared so
/// borrowed schema slots can use one static value instead of allocating a
/// fresh `Bool(true)` per item.
pub(crate) static TRUE_SCHEMA: Value = Value::Bool(true);

fn object_schema_config_from_entries<'a>(
    entries: &'a [(String, Value)],
    index: Arc<ObjectSchemaIndex>,
) -> ObjectSchemaConfig<'a> {
    let properties = match get(entries, "properties") {
        Some(Value::Object(props)) => props.as_slice(),
        _ => &[],
    };
    let pattern_properties = match get(entries, "patternProperties") {
        Some(value @ Value::Object(_)) => Some(value),
        _ => None,
    };
    let additional_properties = get(entries, "additionalProperties");
    ObjectSchemaConfig {
        properties,
        pattern_properties,
        additional_properties,
        index: Some(index),
    }
}

/// parser_schema.py's object config builder, borrowing the schema fields
/// and building a fresh lookup index for standalone (uncached) callers.
#[cfg(test)]
pub(crate) fn object_schema_config<'a>(schema: &'a Value) -> ObjectSchemaConfig<'a> {
    let Value::Object(entries) = schema else {
        return ObjectSchemaConfig::empty();
    };
    let index = Arc::new(ObjectSchemaIndex::new(entries));
    object_schema_config_from_entries(entries, index)
}

/// parser_schema.py's array config builder: the list-form `items` (draft-07
/// tuple validation) lands in `items_list`; the single-schema form in
/// `items_schema`; neither is the "no guidance" case the parser treats as
/// plain repair.
pub(crate) fn array_schema_config<'a>(schema: &'a Value) -> ArraySchemaConfig<'a> {
    let Value::Object(entries) = schema else {
        return ArraySchemaConfig::default();
    };
    let additional_items = get(entries, "additionalItems");
    match get(entries, "items") {
        Some(Value::Array(tuple)) => ArraySchemaConfig {
            items_schema: None,
            items_list: Some(tuple.as_slice()),
            additional_items,
        },
        Some(single) => ArraySchemaConfig {
            items_schema: Some(single),
            items_list: None,
            additional_items,
        },
        None => ArraySchemaConfig {
            items_schema: None,
            items_list: None,
            additional_items,
        },
    }
}

type ResolvedObjectSchema<'a> = (bool, Option<&'a Value>, Option<ObjectSchemaConfig<'a>>);

pub(crate) fn resolve_parser_object_schema<'a>(
    repairer: Option<&SchemaRepairer>,
    root: &'a Value,
    schema: Option<&'a Value>,
) -> Result<ResolvedObjectSchema<'a>, String> {
    let (Some(repairer), Some(schema)) = (repairer, schema) else {
        return Ok((false, schema, None));
    };
    if let Value::Bool(true) = schema {
        return Ok((false, Some(schema), None));
    }
    let resolved = match resolve_schema_at(root, schema)? {
        ResolvedSchema::True => return Ok((false, Some(&TRUE_SCHEMA), None)),
        ResolvedSchema::Schema(resolved) => resolved,
    };
    if !repairer.is_object_schema(resolved) {
        return Ok((false, Some(resolved), None));
    }
    let config = repairer.object_schema_config(resolved);
    Ok((true, Some(resolved), Some(config)))
}

type ResolvedArraySchema<'a> = (bool, Option<&'a Value>, Option<ArraySchemaConfig<'a>>);

pub(crate) fn resolve_parser_array_schema<'a>(
    repairer: Option<&SchemaRepairer>,
    root: &'a Value,
    schema: Option<&'a Value>,
) -> Result<ResolvedArraySchema<'a>, String> {
    let (Some(repairer), Some(schema)) = (repairer, schema) else {
        return Ok((false, schema, None));
    };
    if let Value::Bool(true) = schema {
        return Ok((false, Some(schema), None));
    }
    let resolved = match resolve_schema_at(root, schema)? {
        ResolvedSchema::True => return Ok((false, Some(&TRUE_SCHEMA), None)),
        ResolvedSchema::Schema(resolved) => resolved,
    };
    if !repairer.is_array_schema(resolved) {
        return Ok((false, Some(resolved), None));
    }
    Ok((true, Some(resolved), Some(array_schema_config(resolved))))
}

/// pattern_properties.py's port: the safe literal-plus-anchor subset.
/// Anchored `^token` matches starts, `token$` ends, `^token$` equality, a
/// bare token matches containment: anything whose literal remainder uses
/// regex metacharacters is skipped and reported through the unsupported
/// list for the caller to note. Matches and unsupported patterns borrow
/// from the schema tree rather than cloning per key.
pub(crate) fn match_pattern_properties<'a>(
    pattern_properties: &'a Value,
    key: &str,
) -> (Vec<&'a Value>, Vec<&'a str>) {
    let Value::Object(patterns) = pattern_properties else {
        return (Vec::new(), Vec::new());
    };
    let mut matched = Vec::new();
    let mut unsupported = Vec::new();
    for (pattern, sub) in patterns {
        let anchored_start = pattern.starts_with('^');
        let anchored_end = pattern.ends_with('$');
        let from = usize::from(anchored_start);
        // The `-1 if anchored_end` slice: byte-safe because both anchors
        // are ASCII (one byte), so the cuts always land on char boundaries.
        let literal = &pattern[from..pattern.len() - usize::from(anchored_end)];
        if literal
            .chars()
            .any(|c| UNSUPPORTED_REGEX_TOKENS.contains(&c))
        {
            unsupported.push(pattern.as_str());
            continue;
        }
        let hit = match (anchored_start, anchored_end) {
            (true, true) => key == literal,
            (true, false) => key.starts_with(literal),
            (false, true) => key.ends_with(literal),
            (false, false) => key.contains(literal),
        };
        if hit {
            matched.push(sub);
        }
    }
    (matched, unsupported)
}

/// Upstream's `normalize_missing_values`: the repair tree's empty corners
/// fold to `""`, recursively; the typed tree cannot hold non-JSON values
/// (the Python side's errors are structurally unreachable), so this is a
/// total walk over a `Result` skin the callers share.
pub(crate) fn normalize_missing_values(value: Value) -> Result<Value, String> {
    match value {
        Value::Missing => Ok(Value::Str(String::new())),
        Value::Array(items) => items
            .into_iter()
            .map(normalize_missing_values)
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Array),
        Value::Object(entries) => entries
            .into_iter()
            .map(|(key, item)| normalize_missing_values(item).map(|value| (key, value)))
            .collect::<Result<Vec<_>, _>>()
            .map(Value::Object),
        scalar => Ok(scalar),
    }
}

// ============================================================
// Small typed helpers: keyword accessors, branch synthesis, key
// folding, entry surgery, the Value <-> serde_json boundary, dates.
// ============================================================

/// Read one keyword off an object-schema's entries (the typed `dict.get`).
fn get<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn get_array<'a>(entries: &'a [(String, Value)], key: &str) -> Option<&'a [Value]> {
    match get(entries, key) {
        Some(Value::Array(items)) => Some(items),
        _ => None,
    }
}

/// The `"default"` member of one property schema, when it is there.
fn prop_default(prop: &Value) -> Option<&Value> {
    if let Value::Object(entries) = prop {
        get(entries, "default")
    } else {
        None
    }
}

/// Whether `kind` is a JSON Schema type name the repairer can narrow to.
fn is_supported_schema_type(kind: &str) -> bool {
    matches!(
        kind,
        "array" | "boolean" | "integer" | "null" | "number" | "object" | "string"
    )
}

/// Upstream's `{**schema, "type": t}` synthesized branch for type-union
/// member `t`: the same keyword set, narrowed to one type.
fn synthesize_branch(schema: &Value, kind: &str) -> Value {
    #[cfg(test)]
    SYNTHESIZED_BRANCH_BUILDS.with(|count| count.set(count.get() + 1));
    let Value::Object(entries) = schema else {
        return schema.clone();
    };
    let mut branch: Vec<(String, Value)> = entries
        .iter()
        .filter(|(k, _)| k != "type")
        .cloned()
        .collect();
    branch.push(("type".into(), Value::Str(kind.into())));
    Value::Object(branch)
}

/// The schema's own nesting depth (dict/array levels): upstream's
/// deep-schema failures come from validation-side recursion, so the
/// constructor gates the tree itself: a schema deeper than the cap can
/// never validate, and carries the normalized error from the start.
///
/// Self-capped like its siblings ([`schema_has_formats`] below, the
/// iterative node-budget scans): the recursion is the MEASURING
/// instrument for the depth gate, so an internal cap is the gate's own
/// correctness — the raw `Value` tree is Rust-constructible to
/// stack-overflow depths (the Python boundary caps its own decode at
/// [`MAX_SCHEMA_WALK_DEPTH`], but the Rust `repair` API accepts any
/// tree), and a self-uncapped walk would overflow the stack computing
/// the very number the gate refuses on. The cap returns a depth past
/// the cap, short-circuiting the max to the gate's refusal immediately.
fn schema_nesting(value: &Value, depth: usize) -> usize {
    if depth > MAX_SCHEMA_DEPTH {
        return depth;
    }
    match value {
        Value::Object(entries) => entries
            .iter()
            .map(|(_, member)| schema_nesting(member, depth + 1))
            .max()
            .unwrap_or(depth),
        Value::Array(items) => items
            .iter()
            .map(|item| schema_nesting(item, depth + 1))
            .max()
            .unwrap_or(depth),
        _ => depth,
    }
}

/// Whether the schema tree declares any `format: date`/`date-time`
/// (depth-capped): the fast path only pays for the date pre-pass when one
/// of these exists.
fn schema_has_formats(schema: &Value, depth: usize) -> bool {
    if depth > MAX_SCHEMA_DEPTH {
        return false;
    }
    match schema {
        Value::Object(entries) => {
            if let Some(Value::Str(format)) = get(entries, "format")
                && (date_format_of(format).is_some() || format == "uuid")
            {
                return true;
            }
            entries
                .iter()
                .any(|(_, member)| schema_has_formats(member, depth + 1))
        }
        Value::Array(items) => items.iter().any(|item| schema_has_formats(item, depth + 1)),
        _ => false,
    }
}

/// The `type` keyword test behind the shape probes: a string spelling or a
/// member of the list spelling.
fn schema_type_allows(entries: &[(String, Value)], kind: &str) -> bool {
    match get(entries, "type") {
        Some(Value::Str(name)) => name == kind,
        // A non-string, non-list `type` (e.g. a number) is a schema-author
        // error the validator reports; the shape probes stay quiet.
        Some(Value::Array(names)) => names
            .iter()
            .any(|name| matches!(name, Value::Str(name) if name == kind)),
        _ => false,
    }
}

/// The normalization fold behind the deterministic key ladder: lowercase,
/// then drop every separator and whitespace char, so `first_name`,
/// `first-name`, `First Name` and `FIRSTNAME` all fold to `firstname`.
/// Only the exact one-property fold match remaps: everything else falls
/// through to the fuzzy tier.
fn fold_key(key: &str) -> String {
    key.to_lowercase()
        .chars()
        .filter(|c| *c != '_' && *c != '-' && !c.is_whitespace())
        .collect()
}

/// The tors-native comma-split candidate parts: split on top-level commas,
/// trimmed; empty parts stay (they fail validation naturally unless the
/// items schema allows empty strings).
fn comma_parts(text: &str) -> Vec<String> {
    text.split(',')
        .map(|part| part.trim().to_string())
        .collect()
}

/// Whether the array schema actually guides items (the comma-split only
/// runs when there is an items schema to repair through).
fn array_is_guided(schema: &Value) -> bool {
    if let Value::Object(entries) = schema {
        matches!(
            get(entries, "items"),
            Some(Value::Array(_)) | Some(Value::Object(_))
        )
    } else {
        false
    }
}

/// Rename one entry in place (the remap's key surgery), using `index` to
/// keep lookups O(1) on wide objects.
fn rename_entry<T>(entries: &mut [(String, T)], index: &mut EntryIndex, from: &str, to: &str) {
    if let Some(slot) = index.slot(entries, from) {
        entries[slot].0 = to.to_string();
        index.rename(from, to, slot);
    }
}

/// The document side of the wide-object shape ([`EntryIndex`]: the
/// companion of `ObjectSchemaConfig`'s schema-side indexes and
/// `ObjectBuilder`'s parse-side index, same [`LINEAR_OBJECT_MAX`]
/// threshold): the schema walkers consult the document's entries by name
/// once per schema property/required name, so a wide schema turned each
/// pass into an O(properties x document) scan. Past the threshold the
/// index maps every key to its first-occurrence slot (the linear scan's
/// exact answer, `find`'s semantics); under it the linear scan stays.
///
/// The map owns its keys so the index never pins a borrow on the
/// document: the walkers mutate between lookups (salvage fills, rename
/// surgery), and the slot reads take the entries slice afresh. The
/// key-clone cost is one O(document) pass per container.
struct EntryIndex {
    map: Option<HashMap<String, usize>>,
}

impl EntryIndex {
    fn new<T>(entries: &[(String, T)]) -> Self {
        let map = (entries.len() > LINEAR_OBJECT_MAX).then(|| {
            let mut map: HashMap<String, usize> = HashMap::with_capacity(entries.len());
            for (slot, (key, _)) in entries.iter().enumerate() {
                map.entry(key.clone()).or_insert(slot);
            }
            map
        });
        EntryIndex { map }
    }

    /// The first occurrence of `key`, as a slot (`find`'s exact answer).
    fn slot<T>(&self, entries: &[(String, T)], key: &str) -> Option<usize> {
        match &self.map {
            Some(map) => map.get(key).copied(),
            None => entries.iter().position(|(k, _)| k == key),
        }
    }

    /// Track an appended entry (the salvage fill's exact append slot; a
    /// no-op under the threshold, where the scan reads the live entries).
    fn insert(&mut self, key: &str, slot: usize) {
        if let Some(map) = &mut self.map {
            map.insert(key.to_string(), slot);
        }
    }

    /// Track an in-place rename at `slot` (a no-op under the threshold, where
    /// lookups scan the live entries).
    fn rename(&mut self, from: &str, to: &str, slot: usize) {
        if let Some(map) = &mut self.map {
            map.remove(from);
            map.entry(to.to_string()).or_insert(slot);
        }
    }
}

/// Borrowed view pairing an object's live entry slice with its wide-object
/// [`EntryIndex`] so lookup-only helpers such as `key_ladder` can check key
/// presence in O(1).
struct IndexedEntries<'a, T> {
    entries: &'a [(String, T)],
    index: &'a EntryIndex,
}

impl<T> Clone for IndexedEntries<'_, T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Copy for IndexedEntries<'_, T> {}

impl<'a, T> IndexedEntries<'a, T> {
    fn new(entries: &'a [(String, T)], index: &'a EntryIndex) -> Self {
        Self { entries, index }
    }

    fn contains(self, key: &str) -> bool {
        self.index.slot(self.entries, key).is_some()
    }
}

/// The emission plan for one non-property extra key, resolved during
/// the resolution pre-pass (so key-ladder renames land before the
/// properties pass) and consumed by the emission pass in input order:
/// upstream's `value.items()` ordering, pattern folds inline.
enum ExtraPlan<'a> {
    /// patternProperties matched: fold through the first schema, then the
    /// rest in declaration order.
    Pattern(Vec<&'a Value>),
    /// `additionalProperties` is a dict: repair the value through it.
    RepairAdditional,
    /// `additionalProperties` true or absent: keep the normalized value.
    KeepNormalized,
    /// `additionalProperties` false: drop (recorded).
    Drop,
}

/// Classify one ladder-unresolved extra by the schema's
/// `additionalProperties` semantics.
fn extra_plan<'a>(config: &ObjectSchemaConfig<'a>) -> ExtraPlan<'a> {
    match config.additional_properties {
        Some(Value::Object(_)) => ExtraPlan::RepairAdditional,
        Some(Value::Bool(false)) => ExtraPlan::Drop,
        _ => ExtraPlan::KeepNormalized,
    }
}

/// Upstream re-raises `SchemaDefinitionError` (a ValueError subclass)
/// out of its salvage-drop sites: a broken schema is the caller's bug,
/// not salvageable data. The Rust port carries errors as strings, so the
/// §8 catalog's schema-definition messages are matched by prefix; the
/// catalog is closed and pinned by tests.
fn is_schema_definition_error(message: &str) -> bool {
    const SCHEMA_DEFINITION_PREFIXES: [&str; 7] = [
        "Unsupported schema type ",
        "Unresolvable $ref",
        "Unsupported $ref",
        "Circular $ref detected",
        "Schema must be an object",
        "Schema keys must be strings",
        "$ref must be a string",
    ];
    SCHEMA_DEFINITION_PREFIXES
        .iter()
        .any(|prefix| message.starts_with(prefix))
}

/// The effective-schema fan-out for the fast-path pre-passes: a resolved
/// schema's `allOf` members: conjunctive guidance that applies exactly
/// like the parent's own (pydantic v2 emits this shape for model
/// inheritance). Empty for schemas without `allOf`.
fn all_of_members(schema: &Value) -> Vec<&Value> {
    let Value::Object(entries) = schema else {
        return Vec::new();
    };
    match entries.iter().find(|(k, _)| k == "allOf") {
        Some((_, Value::Array(members))) => members.iter().collect(),
        _ => Vec::new(),
    }
}

fn min_items(schema: &Value) -> Option<usize> {
    if let Value::Object(entries) = schema
        && let Some(Value::Int(min)) = get(entries, "minItems")
    {
        return Some((*min).max(0) as usize);
    }
    None
}

fn min_properties(schema: &Value) -> Option<usize> {
    if let Value::Object(entries) = schema
        && let Some(Value::Int(min)) = get(entries, "minProperties")
    {
        return Some((*min).max(0) as usize);
    }
    None
}

/// The `format` declaration of a string subschema, when present.
fn schema_format(schema: &Value) -> Option<&str> {
    if let Value::Object(entries) = schema
        && let Some(Value::Str(format)) = get(entries, "format")
    {
        return Some(format);
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DateFormat {
    Date,
    DateTime,
    Time,
}

fn date_format_of(format: &str) -> Option<DateFormat> {
    match format {
        "date" => Some(DateFormat::Date),
        "date-time" => Some(DateFormat::DateTime),
        "time" => Some(DateFormat::Time),
        _ => None,
    }
}

/// The date parser's verdict: a successful parse (compare against the input
/// to find the no-op case: the caller owns that comparison), an
/// irresolvable month/day ambiguity, or a non-date.
enum DateOutcome {
    Normalized(String),
    Ambiguous,
    Invalid,
}

/// The date/time normalization engine: jiff does all parsing and every
/// calendar/clock validation (`strtime::parse` per shape, the civil
/// `FromStr` parsers for ISO, `BrokenDownTime::to_date`/`to_time` as the
/// validators, the civil types' ISO `Display` as the canonical output).
/// tors contributes only the accept-list (a declarative table of shapes)
/// and the one policy jiff cannot have: US vs day-first numeric dates,
/// where both shapes parsing is the ambiguity (jiff's own `%m` validation
/// already rejects month 13, so "13/04/2024" only parses day-first: the
/// \>12 disambiguation falls out of the library for free). Offset-bearing
/// date-times normalize to UTC (the same instant, `Z` rendering);
/// no-offset inputs keep their no-offset civil rendering; nothing is
/// ever invented.
static DATE_SHAPES: &[&str] = &[
    "%B %d, %Y",
    "%B %d %Y",
    "%b %d, %Y",
    "%b %d %Y",
    "%d %B %Y",
    "%d %B, %Y",
    "%d %b %Y",
    "%d %b, %Y",
    "%Y/%m/%d",
];
static US_SHAPE: &str = "%m/%d/%Y";
static DAY_FIRST_SHAPE: &str = "%d/%m/%Y";
// Space-separated date + clock, in either date spelling (dash or slash).
static DATETIME_SHAPES: &[&str] = &[
    "%Y-%m-%d %H:%M",
    "%Y-%m-%d %H:%M:%S",
    "%Y/%m/%d %H:%M",
    "%Y/%m/%d %H:%M:%S",
];
static TIME_SHAPES: &[&str] = &["%H:%M", "%H:%M:%S"];

fn parse_shape(format: &str, text: &str) -> Option<jiff::fmt::strtime::BrokenDownTime> {
    jiff::fmt::strtime::parse(format, text).ok()
}

/// Whether `text`'s clock specifies second `60` (an RFC 3339 leap second),
/// which `jiff` accepts by clamping to `59`.
fn source_has_leap_second_60(text: &str, format: DateFormat) -> bool {
    let time_part = match format {
        DateFormat::Time => text,
        DateFormat::DateTime => {
            let Some(sep) = text.find(['T', 't', ' ']) else {
                return false;
            };
            &text[sep + 1..]
        }
        DateFormat::Date => return false,
    };
    let Some((_, after_h)) = time_part.split_once(':') else {
        return false;
    };
    let Some((_, after_m)) = after_h.split_once(':') else {
        return false;
    };
    let Some(rest) = after_m.strip_prefix("60") else {
        return false;
    };
    !rest.as_bytes().first().is_some_and(u8::is_ascii_digit)
}

/// Restore `:59` back to `:60` when `jiff` clamped a leap second.
///
/// For UTC-normalized timestamps (`require_utc_2359 == true`), RFC 3339 §5.6
/// leap seconds occur at UTC `23:59:60`; any other UTC minute returns `None`
/// so the caller leaves the source spelling untouched instead of emitting a
/// shifted `:59` timestamp.
fn restore_clamped_datetime_leap_second(
    rendered: String,
    require_utc_2359: bool,
) -> Option<String> {
    let t_pos = rendered.find('T')?;
    let clock_start = t_pos + 1;
    let clock = rendered.get(clock_start..clock_start + 8)?;
    if require_utc_2359 {
        if clock != "23:59:59" {
            return None;
        }
    } else if !clock.ends_with(":59") {
        return None;
    }
    let mut out = rendered;
    out.replace_range(clock_start + 6..clock_start + 8, "60");
    Some(out)
}

fn normalize_date(text: &str, format: DateFormat) -> DateOutcome {
    let text = text.trim();
    match format {
        DateFormat::Date => {
            // ISO first (jiff's own FromStr: strict two-digit padding,
            // so "2024-3-5" stays untouched, while the strtime shapes
            // below are padding-tolerant, so "2024/3/5" normalizes).
            if let Ok(date) = text.parse::<jiff::civil::Date>() {
                return DateOutcome::Normalized(date.to_string());
            }
            for shape in DATE_SHAPES {
                if let Some(broken) = parse_shape(shape, text)
                    && broken.to_date().is_ok()
                {
                    return DateOutcome::Normalized(broken.to_date().expect("checked").to_string());
                }
            }
            // Both numeric shapes parsing is the ambiguity ("03/04/2024");
            // jiff's %m validation already resolved every >12 case.
            let us = parse_shape(US_SHAPE, text).filter(|b| b.to_date().is_ok());
            let day_first = parse_shape(DAY_FIRST_SHAPE, text).filter(|b| b.to_date().is_ok());
            match (us.is_some(), day_first.is_some()) {
                (true, false) => DateOutcome::Normalized(
                    us.expect("checked").to_date().expect("checked").to_string(),
                ),
                (false, true) => DateOutcome::Normalized(
                    day_first
                        .expect("checked")
                        .to_date()
                        .expect("checked")
                        .to_string(),
                ),
                (true, true) => DateOutcome::Ambiguous,
                (false, false) => DateOutcome::Invalid,
            }
        }
        DateFormat::DateTime => {
            let leap_second = source_has_leap_second_60(text, DateFormat::DateTime);
            // Offset-bearing (Z or ±HH:MM) input: the same instant,
            // normalized to UTC by jiff's Timestamp parser.
            if let Ok(stamp) = text.parse::<jiff::Timestamp>() {
                let rendered = stamp.to_string();
                return if leap_second {
                    restore_clamped_datetime_leap_second(rendered, true)
                        .map_or(DateOutcome::Invalid, DateOutcome::Normalized)
                } else {
                    DateOutcome::Normalized(rendered)
                };
            }
            // Civil ISO (T-separated, optional subsecond, no offset).
            if let Ok(datetime) = text.parse::<jiff::civil::DateTime>() {
                let rendered = datetime.to_string();
                return if leap_second {
                    restore_clamped_datetime_leap_second(rendered, false)
                        .map_or(DateOutcome::Invalid, DateOutcome::Normalized)
                } else {
                    DateOutcome::Normalized(rendered)
                };
            }
            // Space-separated ISO date + clock.
            for shape in DATETIME_SHAPES {
                if let Some(broken) = parse_shape(shape, text)
                    && broken.to_datetime().is_ok()
                {
                    let rendered = broken.to_datetime().expect("checked").to_string();
                    return if leap_second {
                        restore_clamped_datetime_leap_second(rendered, false)
                            .map_or(DateOutcome::Invalid, DateOutcome::Normalized)
                    } else {
                        DateOutcome::Normalized(rendered)
                    };
                }
            }
            DateOutcome::Invalid
        }
        DateFormat::Time => {
            let leap_second = source_has_leap_second_60(text, DateFormat::Time);
            for shape in TIME_SHAPES {
                if let Some(broken) = parse_shape(shape, text)
                    && broken.to_time().is_ok()
                {
                    let rendered = broken.to_time().expect("checked").to_string();
                    return if leap_second {
                        rendered
                            .strip_suffix(":59")
                            .map(|prefix| format!("{prefix}:60"))
                            .map_or(DateOutcome::Invalid, DateOutcome::Normalized)
                    } else {
                        DateOutcome::Normalized(rendered)
                    };
                }
            }
            DateOutcome::Invalid
        }
    }
}

/// `format: "uuid"` normalization: canonical lowercase, gated on the
/// actual UUID shape (a case-insensitive full match) so non-UUID strings
/// pass through untouched for validation to judge.
static UUID_SHAPE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
        .expect("the uuid shape is a compile-time constant")
});

fn normalize_uuid(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if UUID_SHAPE.is_match(trimmed) && trimmed.bytes().any(|b| b.is_ascii_uppercase()) {
        Some(trimmed.to_ascii_lowercase())
    } else {
        None
    }
}

/// An integral f64 as its exact integer Value: within i64 range the cast
/// is exact; beyond it, the exact decimal expansion of the binary value
/// (Python's unbounded `int(float)`: `int(1e30)` is
/// 1000000000000000019884624838656, never a saturating cast).
/// Non-integral or non-finite input is None.
fn integral_value(f: f64) -> Option<Value> {
    exact_decimal_of_float(f).map(|digits| {
        if f.abs() < 2f64.powi(63) {
            Value::Int(f as i64)
        } else {
            Value::BigInt(digits)
        }
    })
}

/// A pure integer text as its exact Value: i64 first, then the BigInt
/// fallback for out-of-range magnitudes (Python's unbounded `int(str)`).
fn parse_exact_integer(text: &str) -> Option<Value> {
    if let Ok(n) = text.parse::<i64>() {
        return Some(Value::Int(n));
    }
    normalize_big_int_text(text).map(Value::BigInt)
}

/// Parse one extracted token under the declared numeric type, percent
/// included (integer fields keep the count, number fields take the
/// fraction). The shared tier-3/tier-4 candidate parser.
fn parse_extracted(found: &ExtractedNumber, integral: bool) -> Option<Value> {
    if !found.percent
        && integral
        && let Some(v) = parse_exact_integer(&found.token)
    {
        return Some(v);
    }
    let number = found.token.parse::<f64>().ok()?;
    let value = if found.percent && !integral {
        number / 100.0
    } else {
        number
    };
    if integral {
        integral_value(value)
    } else {
        Some(Value::Float(value))
    }
}

/// Numeric value of an int/float-carrying `Value` for the boolean-coercion
/// membership test (`1.0` counts as `1`; `True` reaches here only via the
/// int lane: upstream excludes `bool` before this).
fn as_number(value: &Value) -> Option<f64> {
    match value {
        Value::Int(n) => Some(*n as f64),
        Value::Float(f) => Some(*f),
        Value::BigInt(text) => text.parse::<f64>().ok(),
        _ => None,
    }
}

/// The fail-closed schema gate for the lossy-`to_serde` corner: a
/// constrained position — `enum` member values, `const`,
/// `minimum`, `maximum`, `exclusiveMinimum`, `exclusiveMaximum`,
/// `multipleOf` — carrying an integer beyond the exact-integer range
/// (`i64::MIN..=u64::MAX`, the lanes `to_serde` maps exactly) refuses the
/// schema outright. The reason is the sharp direction of the loss: the
/// constraint reaches the validator as `f64`, and f64-space neighbors
/// alias, so `enum: [10**25, 10**25 + 10**10]` accepts `10**25 + 5` and
/// `minimum: 10**25` accepts `10**25 - 1` — silent validation of data the
/// schema rejects. Nothing is guessed silently (the locale ladder's own
/// idiom: a mis-fixed value silently corrupts by 1000x), so the whole
/// schema refuses with the offending position's JSON pointer; the caller
/// fixes the schema. The walk is syntactic over the root tree and runs
/// ONCE, in [`SchemaRepairer::new`], where the schema enters — every
/// later compile site (the root validator, the per-subschema lanes, the
/// synthesized transient union branches) compiles nodes of that tree, so
/// one pass covers them all, `$ref`/`allOf`-reachable positions included
/// (`$defs` targets and `allOf` members are tree nodes like any other).
///
/// Deliberately NOT refused (checked against the `Value` enum's variants):
/// `Int` values (i64, exact through the validator); `Float` values (the
/// documented lossy-float schema spelling, unchanged); integers beyond the
/// range at UNCONSTRAINED positions (`default`, `examples`, `description`
/// prose, a non-constrained keyword's own value like `propertyNames` —
/// they constrain nothing, and the document's own huge ints flow as
/// before); and document values (this walk only ever sees the schema).
fn schema_bigint_refusal(schema: &Value) -> Result<(), String> {
    // Two passes: the first is the allocation-free scan an honest schema
    // pays (frames carry no pointer — string building per frame would tax
    // the hot path for a report the happy path never reads); only a
    // REFUSING schema pays the second, pointer-building pass.
    match bigint_offense_scan(schema) {
        Scan::Clean => Ok(()),
        Scan::OverBudget => Err(
            "Input schema exceeds the supported schema node budget; refusing the walk rather than scan unbounded."
                .into(),
        ),
        Scan::Offense => {
            let pointer = offense_pointer(schema)
                .unwrap_or_else(|| "/".into()); // unreachable: the scan found one
            Err(format!(
                "Schema constraint at {pointer} carries an integer outside the exact-integer range (i64::MIN..=u64::MAX): the validator can only compile it as f64, whose neighboring integers alias, so the constraint would silently accept values the schema rejects; the schema is refused."
            ))
        }
    }
}

/// The scan's verdict.
enum Scan {
    Clean,
    /// A lossy BigInt sits at a constrained position (which one: the
    /// pointer pass tells).
    Offense,
    /// Past [`MAX_SCHEMA_WALK_NODES`]: refuse rather than scan unbounded.
    OverBudget,
}

/// One JSON-pointer segment (RFC 6901, the `~0`/`~1` escapes in the same
/// order `resolve_chain` unescapes them).
fn pointer_segment(key: &str) -> String {
    key.replace('~', "~0").replace('/', "~1")
}

/// The lossy-integer test, exactly `to_serde`'s fallback lane: a `BigInt`
/// spelling that fits neither `u64` nor `i64` (those two lanes cross the
/// boundary exactly; only the fallback goes through `f64`, where
/// neighboring integers alias — including negatives below `i64::MIN`, the
/// `i64::MIN` edge's mirror).
fn bigint_lossy(text: &str) -> bool {
    text.parse::<u64>().is_err() && text.parse::<i64>().is_err()
}

/// Walk mode: `Schema` frames are schema positions (a constrained
/// keyword's value flips into `Data`); `Data` frames are constraint DATA —
/// the value of `enum`/`const` — scanned only for lossy integer leaves,
/// never for keywords (an object inside an `enum` is a value to compare,
/// not a schema; its `minimum` key means nothing).
#[derive(Clone, Copy)]
enum WalkMode {
    Schema,
    Data,
}

/// Is a frame's child a constrained position? (The seven keywords whose
/// integer values compile into validators.)
fn is_constrained_keyword(key: &str) -> bool {
    matches!(
        key,
        "enum"
            | "const"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "multipleOf"
    )
}

/// The allocation-free verdict scan: same traversal as
/// [`offense_pointer`] (reverse-pushed children, so any enumeration order
/// either pass fixes is the same), no pointer building, the node budget
/// enforced here. Depth carries no check: the only caller
/// ([`SchemaRepairer::new`]) refuses trees past [`MAX_SCHEMA_DEPTH`]
/// before this runs, so the walk (and the pointer pass it feeds) is
/// depth-bounded by construction.
fn bigint_offense_scan(schema: &Value) -> Scan {
    let mut visited: usize = 0;
    let mut stack: Vec<(&Value, WalkMode)> = vec![(schema, WalkMode::Schema)];
    while let Some((node, mode)) = stack.pop() {
        visited += 1;
        if visited > MAX_SCHEMA_WALK_NODES {
            return Scan::OverBudget;
        }
        match (mode, node) {
            (WalkMode::Schema, Value::Object(entries)) => {
                for (key, value) in entries.iter().rev() {
                    let mode = if is_constrained_keyword(key) {
                        WalkMode::Data
                    } else {
                        WalkMode::Schema
                    };
                    stack.push((value, mode));
                }
            }
            (_, Value::Array(items)) => {
                for item in items.iter().rev() {
                    stack.push((item, mode));
                }
            }
            (WalkMode::Schema, _) => {}
            (WalkMode::Data, Value::BigInt(text)) => {
                if bigint_lossy(text) {
                    return Scan::Offense;
                }
            }
            (WalkMode::Data, Value::Object(entries)) => {
                for (_, value) in entries.iter().rev() {
                    stack.push((value, WalkMode::Data));
                }
            }
            (WalkMode::Data, _) => {}
        }
    }
    Scan::Clean
}

/// The refusing position's JSON pointer: the same traversal,
/// pointer-building only on the failing path (which [`Scan::Offense`]
/// proved bounded by the node budget, and depth-bounded by the caller's
/// nesting gate). `None` cannot happen after an `Offense` scan (same
/// deterministic walk), but a `None`-tolerant return keeps the two passes
/// honest about their coupling.
fn offense_pointer(schema: &Value) -> Option<String> {
    let mut stack: Vec<(&Value, String, WalkMode)> =
        vec![(schema, String::new(), WalkMode::Schema)];
    while let Some((node, pointer, mode)) = stack.pop() {
        match (mode, node) {
            // A schema object: constrained keywords' values become Data
            // (checked to the leaf below), every other member is a schema
            // position (properties, items, allOf, $defs, the works).
            // Children push in REVERSE so the pops run in document order:
            // the reported pointer is the FIRST offending position.
            (WalkMode::Schema, Value::Object(entries)) => {
                for (key, value) in entries.iter().rev() {
                    let child = format!("{pointer}/{}", pointer_segment(key));
                    let mode = if is_constrained_keyword(key) {
                        WalkMode::Data
                    } else {
                        WalkMode::Schema
                    };
                    stack.push((value, child, mode));
                }
            }
            // A schema array (allOf/anyOf/oneOf members, items tuples,
            // enum-position containers reached through Data fallthrough):
            // members stay in the frame's mode (reverse-pushed, same
            // document-order pops).
            (_, Value::Array(items)) => {
                for (index, item) in items.iter().enumerate().rev() {
                    stack.push((item, format!("{pointer}/{index}"), mode));
                }
            }
            // A schema-position non-object (a scalar schema,
            // `true`/`false`): nothing constrained can hide in it.
            (WalkMode::Schema, _) => {}
            // Data mode: the whole point. A lossy BigInt leaf at a
            // constrained position names its pointer.
            (WalkMode::Data, Value::BigInt(text)) => {
                if bigint_lossy(text) {
                    return Some(pointer);
                }
            }
            // Constraint data containers descend as data (a nested
            // `{"a": 10**25}` enum member aliases exactly like a flat
            // one: the comparison is the compiled f64 tree), reverse-
            // pushed like the schema arms.
            (WalkMode::Data, Value::Object(entries)) => {
                for (key, value) in entries.iter().rev() {
                    stack.push((
                        value,
                        format!("{pointer}/{}", pointer_segment(key)),
                        WalkMode::Data,
                    ));
                }
            }
            // Everything else in constraint data (bools, strings, nulls,
            // floats, exact ints) is representable or deliberately out of
            // contract.
            (WalkMode::Data, _) => {}
        }
    }
    None
}

/// The `Value` -> `serde_json::Value` boundary for the validator. Notes on
/// the lossy corners (module docs): objects cross through the sorted
/// `serde_json::Map` (keyword lookup is name-based, so validation is
/// unaffected); `BigInt` beyond `u64` falls back to `f64` — for SCHEMA
/// values this lane is only reachable at unconstrained positions;
/// constrained ones refuse upstream in [`schema_bigint_refusal`], while
/// document values keep flowing through it lossily;
/// non-finite floats reject the whole conversion (schema mode cannot
/// represent them, same as JSON itself); `Missing` cannot arrive
/// (normalized upstream), and renders as `""` defensively.
fn to_serde(value: &Value, depth: usize) -> Result<serde_json::Value, String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("Input schema nesting exceeds the supported schema recursion depth.".into());
    }
    match value {
        Value::Null => Ok(serde_json::Value::Null),
        Value::Bool(flag) => Ok(serde_json::Value::Bool(*flag)),
        Value::Int(n) => Ok(serde_json::Value::Number((*n).into())),
        Value::BigInt(text) => {
            if let Ok(unsigned) = text.parse::<u64>() {
                Ok(serde_json::Value::Number(unsigned.into()))
            } else if let Ok(signed) = text.parse::<i64>() {
                Ok(serde_json::Value::Number(signed.into()))
            } else if let Ok(float) = text.parse::<f64>() {
                serde_json::Number::from_f64(float)
                    .map(serde_json::Value::Number)
                    .ok_or_else(|| {
                        "Value contains non-finite numbers, which JSON Schema validation cannot represent.".to_string()
                    })
            } else {
                Err("Value contains non-finite numbers, which JSON Schema validation cannot represent.".into())
            }
        }
        Value::Float(number) => serde_json::Number::from_f64(*number)
            .map(serde_json::Value::Number)
            .ok_or_else(|| {
                "Value contains non-finite numbers, which JSON Schema validation cannot represent."
                    .to_string()
            }),
        Value::Str(text) => Ok(serde_json::Value::String(text.clone())),
        Value::Array(items) => items
            .iter()
            .map(|item| to_serde(item, depth + 1))
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array),
        Value::Object(entries) => entries
            .iter()
            .map(|(key, item)| to_serde(item, depth + 1).map(|converted| (key.clone(), converted)))
            .collect::<Result<serde_json::Map<_, _>, _>>()
            .map(serde_json::Value::Object),
        Value::Missing => Ok(serde_json::Value::String(String::new())),
    }
}

/// The canonical declaration for a supported validation draft.
fn schema_uri_for_draft(draft: jsonschema::Draft) -> Option<&'static str> {
    match draft {
        jsonschema::Draft::Draft4 => Some("http://json-schema.org/draft-04/schema#"),
        jsonschema::Draft::Draft6 => Some("http://json-schema.org/draft-06/schema#"),
        jsonschema::Draft::Draft7 => Some("http://json-schema.org/draft-07/schema#"),
        jsonschema::Draft::Draft201909 => Some("https://json-schema.org/draft/2019-09/schema"),
        jsonschema::Draft::Draft202012 => Some("https://json-schema.org/draft/2020-12/schema"),
        _ => None,
    }
}

/// The draft in force for `schema`: its own `$schema` declaration when it
/// carries one, the inherited draft otherwise.
fn declared_draft(schema: &Value, inherited: jsonschema::Draft) -> jsonschema::Draft {
    if let Value::Object(entries) = schema
        && let Some(Value::Str(uri)) = get(entries, "$schema")
    {
        return jsonschema::Draft::from_schema_uri(uri);
    }
    inherited
}

/// Upstream's `_prepare_schema_for_validation_node`, run over the schema
/// `Value` into the validator's `serde_json` form. Tuple-form `items` is
/// normalized to `prefixItems` (with `additionalItems` hoisted into
/// `items`) only for 2020-12 validation, where that spelling applies; drafts
/// 4 through 2019-09 keep their native `items` list and `additionalItems`
/// keywords. An explicit `$schema` on any node updates the effective draft
/// for that subtree. This copy exists only for validation: the repairer
/// keeps the schema's original spelling throughout.
fn prepare_for_validation(
    schema: &Value,
    depth: usize,
    draft: jsonschema::Draft,
) -> Result<serde_json::Value, String> {
    if depth > MAX_SCHEMA_DEPTH {
        return Err("Input schema nesting exceeds the supported schema recursion depth.".into());
    }
    if let Value::Object(entries) = schema {
        let draft = declared_draft(schema, draft);
        let rewrite_tuple_items = !matches!(
            draft,
            jsonschema::Draft::Draft4
                | jsonschema::Draft::Draft6
                | jsonschema::Draft::Draft7
                | jsonschema::Draft::Draft201909
        ) && matches!(get(entries, "items"), Some(Value::Array(_)));
        let mut map = Map::new();
        if rewrite_tuple_items && let Some(Value::Array(tuple)) = get(entries, "items") {
            map.insert(
                "prefixItems".into(),
                serde_json::Value::Array(
                    tuple
                        .iter()
                        .map(|item| prepare_for_validation(item, depth + 1, draft))
                        .collect::<Result<Vec<_>, _>>()?,
                ),
            );
            match get(entries, "additionalItems") {
                Some(Value::Bool(false)) => {
                    map.insert("items".into(), serde_json::Value::Bool(false));
                }
                Some(extra @ Value::Object(_)) => {
                    map.insert(
                        "items".into(),
                        prepare_for_validation(extra, depth + 1, draft)?,
                    );
                }
                _ => {}
            }
        }
        for (key, member) in entries {
            if rewrite_tuple_items && (key == "additionalItems" || key == "items") {
                continue;
            }
            map.insert(
                key.clone(),
                prepare_for_validation(member, depth + 1, draft)?,
            );
        }
        return Ok(serde_json::Value::Object(map));
    }
    if let Value::Array(items) = schema {
        return items
            .iter()
            .map(|item| prepare_for_validation(item, depth + 1, draft))
            .collect::<Result<Vec<_>, _>>()
            .map(serde_json::Value::Array);
    }
    to_serde(schema, depth)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn no_log() -> SchemaRepairer {
        SchemaRepairer::new(Value::Bool(true), false, false, NumericLocale::Auto).unwrap()
    }

    fn repairer() -> SchemaRepairer {
        SchemaRepairer::new(Value::Bool(true), false, true, NumericLocale::Auto).unwrap()
    }

    fn obj(entries: Vec<(&str, Value)>) -> Value {
        Value::Object(entries.into_iter().map(|(k, v)| (k.into(), v)).collect())
    }

    #[test]
    fn record_with_recording_off_never_builds_the_diagnostic_payload() {
        let r = no_log();
        let payloads_built = Cell::new(0u32);
        let count = || payloads_built.set(payloads_built.get() + 1);
        r.record(
            "fill",
            || {
                count();
                "$.a".into()
            },
            || {
                count();
                "detail".into()
            },
            || {
                count();
                Some(Value::Int(1))
            },
            || {
                count();
                None
            },
            || {
                count();
                None
            },
        );
        assert_eq!(payloads_built.get(), 0);
        assert!(r.take_diagnostics().is_empty());
    }

    #[test]
    fn record_with_recording_on_builds_each_payload_exactly_once() {
        let r = repairer();
        let payloads_built = Cell::new(0u32);
        let count = || payloads_built.set(payloads_built.get() + 1);
        r.record(
            "fill",
            || {
                count();
                "$.a".into()
            },
            || {
                count();
                "detail".into()
            },
            || {
                count();
                None
            },
            || {
                count();
                Some(Value::Int(1))
            },
            || {
                count();
                Some("hint".into())
            },
        );
        assert_eq!(payloads_built.get(), 5);
        let diags = r.take_diagnostics();
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].action, "fill");
        assert_eq!(diags[0].path, "$.a");
        assert_eq!(diags[0].detail, "detail");
        assert_eq!(diags[0].from, None);
        assert_eq!(diags[0].to, Some(Value::Int(1)));
        assert_eq!(diags[0].suggestion.as_deref(), Some("hint"));
        assert!(r.take_diagnostics().is_empty());
    }

    #[test]
    fn record_payload_may_reenter_the_recorder_without_a_borrow_panic() {
        let r = repairer();
        r.record(
            "outer",
            || {
                assert!(r.recording());
                r.record(
                    "inner",
                    || "$.inner".into(),
                    || "detail".into(),
                    || None,
                    || None,
                    || None,
                );
                "$.outer".into()
            },
            || "detail".into(),
            || None,
            || None,
            || None,
        );
        let diags = r.take_diagnostics();
        assert_eq!(
            diags
                .iter()
                .map(|d| (d.action.as_str(), d.path.as_str()))
                .collect::<Vec<_>>(),
            vec![("inner", "$.inner"), ("outer", "$.outer")]
        );

        let silent = no_log();
        silent.record(
            "outer",
            || {
                silent.record(
                    "inner",
                    || "$.inner".into(),
                    || "detail".into(),
                    || None,
                    || None,
                    || None,
                );
                "$.outer".into()
            },
            || "detail".into(),
            || None,
            || None,
            || None,
        );
        assert!(silent.take_diagnostics().is_empty());
    }

    #[test]
    fn coerce_string_passthrough_and_number_tostring() {
        let schema = obj(vec![("type", Value::Str("string".into()))]);
        let r = repairer();
        assert_eq!(
            r.repair_value(Value::Str("a".into()), &schema, "$")
                .unwrap(),
            Value::Str("a".into())
        );
        assert_eq!(
            r.repair_value(Value::Int(1), &schema, "$").unwrap(),
            Value::Str("1".into())
        );
        assert_eq!(
            r.repair_value(Value::Float(1.5), &schema, "$").unwrap(),
            Value::Str("1.5".into())
        );
        assert!(
            r.repair_value(Value::Bool(true), &schema, "$")
                .is_err_and(|e| e == "Expected string at $.")
        );
    }

    #[test]
    fn coerce_integer_string_and_separators() {
        let schema = obj(vec![("type", Value::Str("integer".into()))]);
        let r = repairer();
        // Tier 1: the whole string.
        assert_eq!(
            r.repair_value(Value::Str("1".into()), &schema, "$")
                .unwrap(),
            Value::Int(1)
        );
        assert_eq!(
            r.repair_value(Value::Str("1.0".into()), &schema, "$")
                .unwrap(),
            Value::Int(1)
        );
        // Tier 2: unambiguous noise (underscores only: a comma that is not
        // a proper group is the extraction tier's ambiguity to refuse).
        assert_eq!(
            r.repair_value(Value::Str("82_461_110".into()), &schema, "$")
                .unwrap(),
            Value::Int(82461110)
        );
        // Structural forms (Auto): both-separator and repeated groups.
        assert_eq!(
            r.repair_value(Value::Str("1,234,567".into()), &schema, "$")
                .unwrap(),
            Value::Int(1234567)
        );
        assert_eq!(
            r.repair_value(Value::Str("1,234.0".into()), &schema, "$")
                .unwrap(),
            Value::Int(1234)
        );
        // Extraction (Auto): single token in prose, sign before currency.
        assert_eq!(
            r.repair_value(Value::Str("USD 50".into()), &schema, "$")
                .unwrap(),
            Value::Int(50)
        );
        assert_eq!(
            r.repair_value(Value::Str("50x".into()), &schema, "$")
                .unwrap(),
            Value::Int(50)
        );
        assert_eq!(
            r.repair_value(Value::Str("-$50".into()), &schema, "$")
                .unwrap(),
            Value::Int(-50)
        );
        assert_eq!(
            r.repair_value(Value::Str("about 50 dollars".into()), &schema, "$")
                .unwrap(),
            Value::Int(50)
        );
        // Percent by declared type: integer keeps the count.
        assert_eq!(
            r.repair_value(Value::Str("50%".into()), &schema, "$")
                .unwrap(),
            Value::Int(50)
        );
        assert_eq!(
            r.repair_value(Value::Str("200%".into()), &schema, "$")
                .unwrap(),
            Value::Int(200)
        );
        // Tier 4 (Auto): the type itself disambiguates: "1,234" has only
        // one integral reading (1234; 1.234 is not an integer).
        assert_eq!(
            r.repair_value(Value::Str("1,234".into()), &schema, "$")
                .unwrap(),
            Value::Int(1234)
        );
        assert_eq!(
            r.repair_value(Value::Str("1.234.567".into()), &schema, "$")
                .unwrap(),
            Value::Int(1234567)
        );
        // A single separated number whose readings all fail the type
        // keeps the retry-able suffix naming the locale knob.
        let err = r
            .repair_value(Value::Str("1,23".into()), &schema, "$")
            .unwrap_err();
        assert!(err.starts_with("Expected integer at $."));
        assert!(err.contains("ambiguous numeric format"));
        // Prose with several numbers (or none) gets upstream's plain
        // rejection: the locale knob cannot change the outcome, so it
        // is not named.
        for plain in ["between 10 and 20", "0x10"] {
            let err = r
                .repair_value(Value::Str(plain.into()), &schema, "$")
                .unwrap_err();
            assert_eq!(err, "Expected integer at $.", "{plain}: {err}");
        }
        // Exactness: Python's int() is unbounded: big strings and big
        // floats become exact BigInts, never saturating casts.
        let big_str_schema = obj(vec![("type", Value::Str("integer".into()))]);
        assert_eq!(
            r.repair_value(
                Value::Str("12345678901234567890123".into()),
                &big_str_schema,
                "$"
            )
            .unwrap(),
            Value::BigInt("12345678901234567890123".into())
        );
        assert_eq!(
            r.repair_value(Value::Float(1e30), &big_str_schema, "$")
                .unwrap(),
            Value::BigInt("1000000000000000019884624838656".into())
        );
        // Type rules unchanged.
        assert_eq!(
            r.repair_value(Value::Float(2.0), &schema, "$").unwrap(),
            Value::Int(2)
        );
        assert!(r.repair_value(Value::Float(2.5), &schema, "$").is_err());
        assert!(r.repair_value(Value::Bool(true), &schema, "$").is_err());
        assert!(
            r.repair_value(Value::Str("abc".into()), &schema, "$")
                .is_err()
        );
    }

    #[test]
    fn coerce_number_extraction_and_percent() {
        let schema = obj(vec![("type", Value::Str("number".into()))]);
        let r = repairer();
        assert_eq!(
            r.repair_value(Value::Str("$1,234.56".into()), &schema, "$")
                .unwrap(),
            Value::Float(1234.56)
        );
        assert_eq!(
            r.repair_value(Value::Str("1.234,56".into()), &schema, "$")
                .unwrap(),
            Value::Float(1234.56)
        );
        // Percent as a fraction for number fields.
        assert_eq!(
            r.repair_value(Value::Str("50%".into()), &schema, "$")
                .unwrap(),
            Value::Float(0.5)
        );
        assert_eq!(
            r.repair_value(Value::Str("0.5%".into()), &schema, "$")
                .unwrap(),
            Value::Float(0.005)
        );
        // Tier 4 (Auto): comma-decimal shapes resolve to their only
        // coherent reading under a number type...
        assert_eq!(
            r.repair_value(Value::Str("0,5".into()), &schema, "$")
                .unwrap(),
            Value::Float(0.5)
        );
        assert_eq!(
            r.repair_value(Value::Str("1,23".into()), &schema, "$")
                .unwrap(),
            Value::Float(1.23)
        );
        assert_eq!(
            r.repair_value(Value::Str("1_000,5".into()), &schema, "$")
                .unwrap(),
            Value::Float(1000.5)
        );
        // ...and "1,234" (both readings coherent) takes the disclosed
        // en-US assumption, with the suggestion naming the discarded
        // reading's locale (suggesting the winner's own is a no-op).
        let r_fresh =
            SchemaRepairer::new(Value::Bool(true), false, true, NumericLocale::Auto).unwrap();
        let value = r_fresh
            .repair_value(Value::Str("1,234".into()), &schema, "$")
            .unwrap();
        assert_eq!(value, Value::Float(1234.0));
        let diags = r_fresh.take_diagnostics();
        let suggests: Vec<&Diagnostic> = diags.iter().filter(|d| d.action == "suggest").collect();
        assert_eq!(suggests.len(), 1, "{diags:?}");
        assert_eq!(suggests[0].suggestion.as_deref(), Some("locale='de-DE'"));
    }

    #[test]
    fn numeric_locale_resolves_ambiguity() {
        let int = obj(vec![("type", Value::Str("integer".into()))]);
        let num = obj(vec![("type", Value::Str("number".into()))]);
        let en = LocaleSpec::DOT_COMMA;
        let de = locale_spec_from_tag("de-DE").expect("listed");
        let fr = locale_spec_from_tag("fr-FR").expect("listed");
        // Auto refuses "1,234"; a locale reads it by its own convention.
        let r_en =
            SchemaRepairer::new(Value::Bool(true), false, true, NumericLocale::Known(en)).unwrap();
        assert_eq!(
            r_en.repair_value(Value::Str("1,234".into()), &int, "$")
                .unwrap(),
            Value::Int(1234)
        );
        let r_de =
            SchemaRepairer::new(Value::Bool(true), false, true, NumericLocale::Known(de)).unwrap();
        assert_eq!(
            r_de.repair_value(Value::Str("1,234".into()), &num, "$")
                .unwrap(),
            Value::Float(1.234)
        );
        assert_eq!(
            r_de.repair_value(Value::Str("1.234".into()), &int, "$")
                .unwrap(),
            Value::Int(1234)
        );
        assert_eq!(
            r_de.repair_value(Value::Str("0,5".into()), &num, "$")
                .unwrap(),
            Value::Float(0.5)
        );
        // French: space grouping, comma decimal.
        let r_fr =
            SchemaRepairer::new(Value::Bool(true), false, true, NumericLocale::Known(fr)).unwrap();
        assert_eq!(
            r_fr.repair_value(Value::Str("1 234,56".into()), &num, "$")
                .unwrap(),
            Value::Float(1234.56)
        );
        // A custom dict carries separators the table does not.
        let custom = LocaleSpec::custom(',', '.');
        let r_custom =
            SchemaRepairer::new(Value::Bool(true), false, true, NumericLocale::Known(custom))
                .unwrap();
        assert_eq!(
            r_custom
                .repair_value(Value::Str("1,234".into()), &num, "$")
                .unwrap(),
            Value::Float(1.234)
        );
        // Tag resolution: region overrides, Lakh refusal, malformed.
        assert_eq!(
            locale_spec_from_tag("de-CH").expect("listed").grouping,
            GroupSeparator::Char('\u{2019}')
        );
        assert_eq!(
            locale_spec_from_tag("es-MX").expect("listed"),
            LocaleSpec::DOT_COMMA
        );
        assert!(locale_spec_from_tag("en-IN").is_none());
        assert!(locale_spec_from_tag("banana!").is_none());
        assert!(locale_spec_from_tag("en_US").is_some());
    }

    #[test]
    fn coerce_boolean_words_and_numbers() {
        let schema = obj(vec![("type", Value::Str("boolean".into()))]);
        let r = repairer();
        for yes in ["yes", "y", "on", "1", "YES", "True", "true"] {
            assert_eq!(
                r.repair_value(Value::Str(yes.into()), &schema, "$")
                    .unwrap(),
                Value::Bool(true),
                "{yes}"
            );
        }
        for no in ["no", "n", "off", "0", "False", "false"] {
            assert_eq!(
                r.repair_value(Value::Str(no.into()), &schema, "$").unwrap(),
                Value::Bool(false),
                "{no}"
            );
        }
        assert_eq!(
            r.repair_value(Value::Int(1), &schema, "$").unwrap(),
            Value::Bool(true)
        );
        assert_eq!(
            r.repair_value(Value::Int(0), &schema, "$").unwrap(),
            Value::Bool(false)
        );
        assert_eq!(
            r.repair_value(Value::Float(1.0), &schema, "$").unwrap(),
            Value::Bool(true)
        );
        assert!(r.repair_value(Value::Float(1.5), &schema, "$").is_err());
        assert!(
            r.repair_value(Value::Str("maybe".into()), &schema, "$")
                .is_err()
        );
    }

    #[test]
    fn coerce_number_and_null() {
        let schema = obj(vec![("type", Value::Str("number".into()))]);
        let r = repairer();
        assert_eq!(
            r.repair_value(Value::Str("1.5".into()), &schema, "$")
                .unwrap(),
            Value::Float(1.5)
        );
        assert_eq!(
            r.repair_value(Value::Str("1,234.5".into()), &schema, "$")
                .unwrap(),
            Value::Float(1234.5)
        );
        let null_schema = obj(vec![("type", Value::Str("null".into()))]);
        assert_eq!(
            r.repair_value(Value::Null, &null_schema, "$").unwrap(),
            Value::Null
        );
        assert!(r.repair_value(Value::Int(0), &null_schema, "$").is_err());
        let bogus = obj(vec![("type", Value::Str("bogus".into()))]);
        assert!(
            r.repair_value(Value::Int(1), &bogus, "$")
                .is_err_and(|e| e == "Unsupported schema type bogus at $.")
        );
    }

    #[test]
    fn missing_value_fills_by_type() {
        let r = repairer();
        let fills = [
            ("string", Value::Str(String::new())),
            ("integer", Value::Int(0)),
            ("number", Value::Int(0)),
            ("boolean", Value::Bool(false)),
            ("array", Value::Array(vec![])),
            ("object", Value::Object(vec![])),
            ("null", Value::Null),
        ];
        for (kind, expected) in fills {
            let schema = obj(vec![("type", Value::Str(kind.into()))]);
            assert_eq!(
                r.repair_value(Value::Missing, &schema, "$").unwrap(),
                expected,
                "{kind}"
            );
        }
        // const > enum[0] > default priority.
        let const_schema = obj(vec![("const", Value::Int(7))]);
        assert_eq!(
            r.repair_value(Value::Missing, &const_schema, "$").unwrap(),
            Value::Int(7)
        );
        let enum_schema = obj(vec![(
            "enum",
            Value::Array(vec![
                Value::Str("first".into()),
                Value::Str("second".into()),
            ]),
        )]);
        assert_eq!(
            r.repair_value(Value::Missing, &enum_schema, "$").unwrap(),
            Value::Str("first".into())
        );
        let default_schema = obj(vec![("default", Value::Str("x".into()))]);
        assert_eq!(
            r.repair_value(Value::Missing, &default_schema, "$")
                .unwrap(),
            Value::Str("x".into())
        );
        let empty_enum = obj(vec![("enum", Value::Array(vec![]))]);
        assert!(r.repair_value(Value::Missing, &empty_enum, "$").is_err());
    }

    #[test]
    fn missing_required_raises_and_optional_default_inserts() {
        let schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    (
                        "required_value",
                        obj(vec![
                            ("type", Value::Str("integer".into())),
                            ("default", Value::Int(1)),
                        ]),
                    ),
                    (
                        "note",
                        obj(vec![
                            ("type", Value::Str("string".into())),
                            ("default", Value::Str("n/a".into())),
                        ]),
                    ),
                ]),
            ),
            (
                "required",
                Value::Array(vec![Value::Str("required_value".into())]),
            ),
        ]);
        let r = repairer();
        assert!(
            r.repair_value(Value::Object(vec![]), &schema, "$")
                .is_err_and(|e| e == "Missing required properties at $: required_value")
        );
        assert_eq!(
            r.repair_value(obj(vec![("required_value", Value::Int(1))]), &schema, "$")
                .unwrap(),
            obj(vec![
                ("required_value", Value::Int(1)),
                ("note", Value::Str("n/a".into()))
            ])
        );
    }

    #[test]
    fn double_serialized_unwrap_standard_and_salvage() {
        let schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![(
                    "summary",
                    obj(vec![
                        ("type", Value::Str("object".into())),
                        (
                            "properties",
                            obj(vec![
                                ("verdict", obj(vec![("type", Value::Str("string".into()))])),
                                (
                                    "confidence",
                                    obj(vec![("type", Value::Str("string".into()))]),
                                ),
                            ]),
                        ),
                        (
                            "required",
                            Value::Array(vec![
                                Value::Str("verdict".into()),
                                Value::Str("confidence".into()),
                            ]),
                        ),
                    ]),
                )]),
            ),
            ("required", Value::Array(vec![Value::Str("summary".into())])),
        ]);
        let raw = Value::Str("{\"verdict\": \"malicious\", \"confidence\": \"high\"}".into());
        let expected = obj(vec![
            ("verdict", Value::Str("malicious".into())),
            ("confidence", Value::Str("high".into())),
        ]);
        let std = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        assert_eq!(
            std.repair_value(
                Value::Object(vec![("summary".into(), raw.clone())]),
                &schema,
                "$"
            )
            .unwrap(),
            Value::Object(vec![("summary".into(), expected.clone())])
        );
        // Malformed double-serialized strings repair only under salvage.
        let malformed = Value::Str("{verdict: malicious, confidence: high}".into());
        assert!(
            std.repair_value(
                Value::Object(vec![("summary".into(), malformed.clone())]),
                &schema,
                "$"
            )
            .is_err()
        );
        let salv = SchemaRepairer::new(schema.clone(), true, false, NumericLocale::Auto).unwrap();
        assert_eq!(
            salv.repair_value(
                Value::Object(vec![("summary".into(), malformed)]),
                &schema,
                "$"
            )
            .unwrap(),
            Value::Object(vec![("summary".into(), expected)])
        );
    }

    #[test]
    fn union_anyof_with_defs_ref() {
        let schema = Value::Object(vec![
            (
                "$defs".into(),
                obj(vec![(
                    "Item",
                    obj(vec![
                        ("type", Value::Str("object".into())),
                        (
                            "properties",
                            obj(vec![(
                                "name",
                                obj(vec![
                                    ("type", Value::Str("string".into())),
                                    ("pattern", Value::Str("^example$".into())),
                                ]),
                            )]),
                        ),
                        ("required", Value::Array(vec![Value::Str("name".into())])),
                    ]),
                )]),
            ),
            ("type".into(), Value::Str("object".into())),
            (
                "properties".into(),
                obj(vec![(
                    "value",
                    obj(vec![(
                        "anyOf",
                        Value::Array(vec![
                            obj(vec![
                                ("type", Value::Str("array".into())),
                                (
                                    "items",
                                    obj(vec![("$ref", Value::Str("#/$defs/Item".into()))]),
                                ),
                            ]),
                            obj(vec![("type", Value::Str("null".into()))]),
                        ]),
                    )]),
                )]),
            ),
            (
                "required".into(),
                Value::Array(vec![Value::Str("value".into())]),
            ),
        ]);
        let r = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        let good = obj(vec![(
            "value",
            Value::Array(vec![obj(vec![("name", Value::Str("example".into()))])]),
        )]);
        assert_eq!(
            r.repair_value(good, &schema, "$").unwrap(),
            obj(vec![(
                "value",
                Value::Array(vec![obj(vec![("name", Value::Str("example".into()))])])
            )])
        );
        let bad = obj(vec![(
            "value",
            Value::Array(vec![obj(vec![("name", Value::Int(1))])]),
        )]);
        assert!(r.repair_value(bad, &schema, "$").is_err());
    }

    #[test]
    fn ref_cycles_and_shapes() {
        let circular = obj(vec![
            ("$ref", Value::Str("#/definitions/a".into())),
            (
                "definitions",
                obj(vec![(
                    "a",
                    obj(vec![("$ref", Value::Str("#/definitions/a".into()))]),
                )]),
            ),
        ]);
        let r = SchemaRepairer::new(circular.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(
            r.repair_value(Value::Object(vec![]), &circular, "$")
                .is_err_and(|e| e.contains("Circular $ref"))
        );
        let non_string = obj(vec![("$ref", Value::Int(123))]);
        let r2 =
            SchemaRepairer::new(non_string.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(
            r2.repair_value(Value::Object(vec![]), &non_string, "$")
                .is_err_and(|e| e == "$ref must be a string.")
        );
        let foreign = obj(vec![("$ref", Value::Str("http://x/y.json".into()))]);
        let r3 = SchemaRepairer::new(foreign.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(
            r3.repair_value(Value::Object(vec![]), &foreign, "$")
                .is_err_and(|e| e.contains("Unsupported $ref"))
        );
        let missing = obj(vec![("$ref", Value::Str("#/definitions/nope".into()))]);
        let r4 = SchemaRepairer::new(missing.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(
            r4.repair_value(Value::Object(vec![]), &missing, "$")
                .is_err_and(|e| e.contains("Unresolvable $ref"))
        );
        assert!(
            no_log().is_object_schema(&obj(vec![("properties", obj(vec![]))]))
                && !no_log().is_object_schema(&Value::Bool(true))
        );
        assert!(
            no_log().is_array_schema(&obj(vec![("items", obj(vec![]))]))
                && !no_log().is_array_schema(&Value::Bool(true))
        );
    }

    #[test]
    fn deep_schemas_raise_instead_of_overflowing() {
        let mut schema = obj(vec![("type", Value::Str("string".into()))]);
        for _ in 0..550 {
            schema = obj(vec![("allOf", Value::Array(vec![schema]))]);
        }
        let r = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(
            r.repair_value(Value::Str("ok".into()), &schema, "$")
                .is_err_and(|e| e.contains("schema recursion depth"))
        );
        let mut nested = obj(vec![("type", Value::Str("string".into()))]);
        for depth in 0..550 {
            nested = obj(vec![
                ("type", Value::Str("object".into())),
                (
                    "properties",
                    obj(vec![(format!("level_{depth}").as_str(), nested)]),
                ),
            ]);
        }
        let r2 = SchemaRepairer::new(nested.clone(), false, false, NumericLocale::Auto).unwrap();
        // The properties-depth raise surfaces through the full repair flow
        // (validation-side, like upstream): the repair alone returns the
        // empty object, the final validation raises.
        assert_eq!(
            r2.repair_value(Value::Object(vec![]), &nested, "$")
                .unwrap(),
            Value::Object(vec![])
        );
        assert!(
            crate::json_repair::repair(
                "{}",
                &RepairConfig {
                    schema: Some(nested),
                    ..RepairConfig::default()
                }
            )
            .is_err_and(|e| e.contains("schema recursion depth"))
        );
    }

    /// The beyond-u64 integer spelling the tests share (10**25: far past
    /// u64::MAX, and lossy in f64 — 1e25's neighbors step by 2**20).
    fn big() -> Value {
        Value::BigInt("10000000000000000000000000".into())
    }

    /// The gate's refusal message for one schema (panic, not `unwrap_err`:
    /// the repairer deliberately carries no `Debug`).
    fn refusal(schema: Value) -> String {
        match SchemaRepairer::new(schema, false, false, NumericLocale::Auto) {
            Err(message) => message,
            Ok(_) => panic!("schema must refuse"),
        }
    }

    #[test]
    fn constrained_bigint_positions_refuse_with_pointer() {
        // Each constrained keyword, one beyond-u64 integer: the schema
        // refuses fail-closed and the error names the offending position's
        // JSON pointer.
        let cases: Vec<(&str, Value, &str)> = vec![
            ("enum", Value::Array(vec![big(), Value::Int(3)]), "/enum/0"),
            ("const", big(), "/const"),
            ("minimum", big(), "/minimum"),
            ("maximum", big(), "/maximum"),
            ("exclusiveMinimum", big(), "/exclusiveMinimum"),
            ("exclusiveMaximum", big(), "/exclusiveMaximum"),
            ("multipleOf", big(), "/multipleOf"),
        ];
        for (key, value, pointer) in cases {
            let schema = obj(vec![(key, value)]);
            let message = refusal(schema);
            assert!(
                message.contains(pointer),
                "{key}: message {message:?} lacks pointer {pointer}"
            );
            assert!(
                message.contains("outside the exact-integer range"),
                "{key}: {message}"
            );
        }
        // The negative mirror: below i64::MIN is the same lossy lane
        // (to_serde's fallback), the same refusal.
        let negative = obj(vec![(
            "minimum",
            Value::BigInt("-10000000000000000000000000".into()),
        )]);
        let message = refusal(negative);
        assert!(message.contains("/minimum"), "{message}");
    }

    #[test]
    fn constrained_bigint_honest_values_stay_exact() {
        // In-range integers never refuse, at any of the constrained
        // positions (10**18 is past f64's exact-integer grid but inside
        // u64: exactly what the gate must keep admitting), and the
        // u64-lane constraint still rejects honestly.
        for schema in [
            obj(vec![(
                "enum",
                Value::Array(vec![Value::BigInt("1000000000000000000".into())]),
            )]),
            obj(vec![(
                "minimum",
                Value::BigInt("9223372036854775808".into()),
            )]),
            obj(vec![("const", Value::Int(i64::MIN))]),
            obj(vec![("multipleOf", Value::Float(0.5))]),
        ] {
            SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto)
                .unwrap_or_else(|e| panic!("{schema:?}: {e}"));
        }
        // The 2**63 minimum (u64 lane, exact at the boundary) really
        // rejects 2**63 - 1: honesty of the lane the gate protects.
        let schema = obj(vec![(
            "minimum",
            Value::BigInt("9223372036854775808".into()),
        )]);
        let r = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(!r.is_valid(&Value::BigInt("9223372036854775807".into()), &schema));
        assert!(r.is_valid(&Value::BigInt("9223372036854775808".into()), &schema));
        // The float spelling stays the documented lossy-float contract
        // (a schema-author's f64 is a deliberate lossy spelling; only
        // INTEGER values past u64 refuse).
        let float = obj(vec![("minimum", Value::Float(1e25))]);
        SchemaRepairer::new(float, false, false, NumericLocale::Auto).unwrap();
    }

    #[test]
    fn nested_allof_and_ref_reachable_positions_refuse() {
        // properties-nested: the pointer is the full path.
        let nested = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![("x", obj(vec![("minimum", big())]))]),
            ),
        ]);
        let message = refusal(nested);
        assert!(message.contains("/properties/x/minimum"), "{message}");
        // allOf-reachable: the fold's members are tree nodes, the walk
        // sees the position without dereferencing anything.
        let folded = obj(vec![(
            "allOf",
            Value::Array(vec![obj(vec![("maximum", big())])]),
        )]);
        let message = refusal(folded);
        assert!(message.contains("/allOf/0/maximum"), "{message}");
        // $ref-reachable: $defs targets live in the root tree, so the
        // syntactic walk finds what the ref resolves to; the pointer
        // names the def position.
        let referenced = obj(vec![
            (
                "$defs",
                obj(vec![(
                    "big",
                    obj(vec![("enum", Value::Array(vec![big()]))]),
                )]),
            ),
            (
                "oneOf",
                Value::Array(vec![obj(vec![("$ref", Value::Str("#/$defs/big".into()))])]),
            ),
        ]);
        let message = refusal(referenced);
        assert!(message.contains("/$defs/big/enum/0"), "{message}");
    }

    #[test]
    fn unconstrained_bigints_never_refuse() {
        // The gate is keyword-scoped: huge integers at positions that
        // constrain nothing (default, examples, description prose, the
        // value of a non-constrained keyword like propertyNames, and
        // nested unconstrained keywords) pass, and the document's own
        // huge ints flow as before (to_serde's document lane unchanged).
        for schema in [
            obj(vec![("default", big())]),
            obj(vec![("examples", Value::Array(vec![big()]))]),
            obj(vec![(
                "description",
                Value::Str("values near 10**25 exist".into()),
            )]),
            obj(vec![("propertyNames", big())]),
            obj(vec![("required", Value::Array(vec![big()]))]),
        ] {
            SchemaRepairer::new(schema, false, false, NumericLocale::Auto)
                .unwrap_or_else(|e| panic!("unconstrained position must not refuse: {e}"));
        }
        // A schema whose ONLY huge integer is a member VALUE nested inside
        // an honest enum member object still refuses (the equality
        // constraint aliases exactly like a flat one), naming the data
        // pointer through the member.
        let data_nested = obj(vec![(
            "enum",
            Value::Array(vec![obj(vec![("a", Value::Array(vec![big()]))])]),
        )]);
        let message = refusal(data_nested);
        assert!(message.contains("/enum/0/a/0"), "{message}");
    }

    #[test]
    fn the_walk_refuses_at_the_node_cap() {
        // A schema past the walk budget refuses outright rather than scan
        // unbounded (the canon MAX_WALK_NODES convention): a flat 2M-leaf
        // array is the cheapest shape past the cap.
        let huge = Value::Array(vec![Value::Int(0); MAX_SCHEMA_WALK_NODES + 1]);
        let message = schema_bigint_refusal(&huge).unwrap_err();
        assert!(message.contains("node budget"), "{message}");
        // Just inside the cap (the root visit counts too): no refusal (an
        // honest huge schema walks).
        let inside = Value::Array(vec![Value::Int(0); MAX_SCHEMA_WALK_NODES - 1]);
        assert!(schema_bigint_refusal(&inside).is_ok());
    }

    #[test]
    fn validation_gate_accepts_and_rejects() {
        let schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![(
                    "value",
                    obj(vec![("type", Value::Str("integer".into()))]),
                )]),
            ),
            ("required", Value::Array(vec![Value::Str("value".into())])),
        ]);
        let r = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(r.is_valid(&obj(vec![("value", Value::Int(1))]), &schema));
        assert!(!r.is_valid(&obj(vec![("value", Value::Str("x".into()))]), &schema));
        assert!(
            r.validate(&obj(vec![("value", Value::Str("x".into()))]), &schema)
                .is_err()
        );
        let nan = obj(vec![("value", Value::Float(f64::NAN))]);
        assert!(
            r.validate(&nan, &schema)
                .is_err_and(|e| e.contains("non-finite"))
        );
    }

    #[test]
    fn tuple_items_and_min_items() {
        let schema = obj(vec![
            ("type", Value::Str("array".into())),
            (
                "items",
                Value::Array(vec![
                    obj(vec![("type", Value::Str("integer".into()))]),
                    obj(vec![("type", Value::Str("string".into()))]),
                ]),
            ),
            ("minItems", Value::Int(2)),
        ]);
        let r = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        // Positional tuple validation: "1" coerces to 1, 7 coerces to "7".
        assert_eq!(
            r.repair_value(
                Value::Array(vec![Value::Str("1".into()), Value::Int(7)]),
                &schema,
                "$"
            )
            .unwrap(),
            Value::Array(vec![Value::Int(1), Value::Str("7".into())])
        );
        assert!(
            r.repair_value(Value::Array(vec![Value::Int(1)]), &schema, "$")
                .is_err_and(|e| e == "Array at $ does not meet minItems.")
        );
    }

    #[test]
    fn salvage_drops_items_and_maps_lists() {
        let items_schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    ("id", obj(vec![("type", Value::Str("integer".into()))])),
                    ("score", obj(vec![("type", Value::Str("number".into()))])),
                ]),
            ),
            (
                "required",
                Value::Array(vec![Value::Str("id".into()), Value::Str("score".into())]),
            ),
        ]);
        let schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![(
                    "items",
                    obj(vec![
                        ("type", Value::Str("array".into())),
                        ("items", items_schema),
                    ]),
                )]),
            ),
            ("required", Value::Array(vec![Value::Str("items".into())])),
        ]);
        let raw = obj(vec![(
            "items",
            Value::Array(vec![
                obj(vec![("id", Value::Int(1)), ("score", Value::Float(85.6))]),
                obj(vec![
                    ("id", Value::Int(2)),
                    ("score", Value::Str("N/A".into())),
                ]),
            ]),
        )]);
        let std = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        assert!(std.repair_value(raw.clone(), &schema, "$").is_err());
        let salv = SchemaRepairer::new(schema.clone(), true, false, NumericLocale::Auto).unwrap();
        assert_eq!(
            salv.repair_value(raw, &schema, "$").unwrap(),
            obj(vec![(
                "items",
                Value::Array(vec![obj(vec![
                    ("id", Value::Int(1)),
                    ("score", Value::Float(85.6))
                ])])
            )])
        );
        let map_schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    ("name", obj(vec![("type", Value::Str("string".into()))])),
                    (
                        "tags",
                        obj(vec![
                            ("type", Value::Str("array".into())),
                            ("items", obj(vec![("type", Value::Str("string".into()))])),
                        ]),
                    ),
                ]),
            ),
            (
                "required",
                Value::Array(vec![Value::Str("name".into()), Value::Str("tags".into())]),
            ),
        ]);
        let salv_map =
            SchemaRepairer::new(map_schema.clone(), true, false, NumericLocale::Auto).unwrap();
        let list = Value::Array(vec![
            Value::Str("hello".into()),
            Value::Array(vec![Value::Str("a".into()), Value::Str("b".into())]),
        ]);
        assert_eq!(
            salv_map.repair_value(list, &map_schema, "$").unwrap(),
            obj(vec![
                ("name", Value::Str("hello".into())),
                (
                    "tags",
                    Value::Array(vec![Value::Str("a".into()), Value::Str("b".into())])
                )
            ])
        );
    }

    #[test]
    fn key_ladder_normalization_before_fuzzy() {
        let schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    (
                        "first_name",
                        obj(vec![("type", Value::Str("string".into()))]),
                    ),
                    ("age", obj(vec![("type", Value::Str("integer".into()))])),
                ]),
            ),
            (
                "required",
                Value::Array(vec![
                    Value::Str("first_name".into()),
                    Value::Str("age".into()),
                ]),
            ),
            ("additionalProperties", Value::Bool(false)),
        ]);
        let salvage =
            SchemaRepairer::new(schema.clone(), false, true, NumericLocale::Auto).unwrap();
        // Kebab, case, and space variants fold to the same property.
        for variant in ["First Name", "first-name", "FIRST_NAME", "firstname"] {
            let input = obj(vec![
                (variant, Value::Str("Ada".into())),
                ("age", Value::Int(30)),
            ]);
            let out = salvage.repair_value(input, &schema, "$").unwrap();
            assert_eq!(
                out,
                obj(vec![
                    ("first_name", Value::Str("Ada".into())),
                    ("age", Value::Int(30))
                ]),
                "{variant}"
            );
        }
        let diags = salvage.take_diagnostics();
        assert!(diags.iter().filter(|d| d.action == "remap_key").count() >= 4);
        // An unknown key with no confident match drops cleanly.
        let dropped = obj(vec![
            ("zzqx", Value::Str("x".into())),
            ("first_name", Value::Str("Ada".into())),
            ("age", Value::Int(30)),
        ]);
        assert_eq!(
            salvage.repair_value(dropped, &schema, "$").unwrap(),
            obj(vec![
                ("first_name", Value::Str("Ada".into())),
                ("age", Value::Int(30))
            ])
        );
        // No remap when the target property is already present (the typo
        // stays a drop, never an overwrite of real data).
        let clash = obj(vec![
            ("first_name", Value::Str("Ada".into())),
            ("first-name", Value::Str("Eve".into())),
            ("age", Value::Int(30)),
        ]);
        assert_eq!(
            salvage.repair_value(clash, &schema, "$").unwrap(),
            obj(vec![
                ("first_name", Value::Str("Ada".into())),
                ("age", Value::Int(30))
            ])
        );
    }

    #[test]
    fn enum_suggestion_suffix() {
        let schema = obj(vec![
            ("type", Value::Str("string".into())),
            (
                "enum",
                Value::Array(vec![Value::Str("blue".into()), Value::Str("green".into())]),
            ),
        ]);
        let r = repairer();
        assert_eq!(
            r.repair_value(Value::Str("blue".into()), &schema, "$")
                .unwrap(),
            Value::Str("blue".into())
        );
        assert!(
            r.repair_value(Value::Str("blu".into()), &schema, "$")
                .is_err_and(|e| e == "Value at $ does not match enum. Did you mean 'blue'?")
        );
        let diags = r.take_diagnostics();
        assert!(
            diags.iter().any(|d| d.action == "suggest"
                && d.suggestion.as_deref() == Some("did you mean 'blue'?"))
        );
    }

    #[test]
    fn date_normalization_accept_list() {
        let date = obj(vec![
            ("type", Value::Str("string".into())),
            ("format", Value::Str("date".into())),
        ]);
        let r = repairer();
        assert_eq!(
            r.repair_value(Value::Str("2024/03/15".into()), &date, "$")
                .unwrap(),
            Value::Str("2024-03-15".into())
        );
        assert_eq!(
            r.repair_value(Value::Str("March 15, 2024".into()), &date, "$")
                .unwrap(),
            Value::Str("2024-03-15".into())
        );
        assert_eq!(
            r.repair_value(Value::Str("15 Mar 2024".into()), &date, "$")
                .unwrap(),
            Value::Str("2024-03-15".into())
        );
        assert_eq!(
            r.repair_value(Value::Str("2024-03-15".into()), &date, "$")
                .unwrap(),
            Value::Str("2024-03-15".into())
        );
        // 13 can only be a day: disambiguated.
        assert_eq!(
            r.repair_value(Value::Str("13/04/2024".into()), &date, "$")
                .unwrap(),
            Value::Str("2024-04-13".into())
        );
        // Both fit: ambiguous, unchanged, with a suggestion recorded.
        assert_eq!(
            r.repair_value(Value::Str("03/04/2024".into()), &date, "$")
                .unwrap(),
            Value::Str("03/04/2024".into())
        );
        assert!(r.take_diagnostics().iter().any(|d| d.action == "suggest"));
        // Impossible: unchanged.
        assert_eq!(
            r.repair_value(Value::Str("2024-02-30".into()), &date, "$")
                .unwrap(),
            Value::Str("2024-02-30".into())
        );
        assert_eq!(
            r.repair_value(Value::Str("2023-02-29".into()), &date, "$")
                .unwrap(),
            Value::Str("2023-02-29".into())
        );
        let datetime = obj(vec![
            ("type", Value::Str("string".into())),
            ("format", Value::Str("date-time".into())),
        ]);
        assert_eq!(
            r.repair_value(Value::Str("2024-03-15 14:30".into()), &datetime, "$")
                .unwrap(),
            Value::Str("2024-03-15T14:30:00".into())
        );
        assert_eq!(
            r.repair_value(
                Value::Str("2024-03-15T14:30:00.500+0530".into()),
                &datetime,
                "$"
            )
            .unwrap(),
            // Offset-bearing input normalizes to its UTC instant: the
            // same moment, jiff's rendering (minimal subsecond, Z).
            Value::Str("2024-03-15T09:00:00.5Z".into())
        );
        assert_eq!(
            r.repair_value(Value::Str("2024-03-15T14:30:00Z".into()), &datetime, "$")
                .unwrap(),
            Value::Str("2024-03-15T14:30:00Z".into())
        );
        // The time format: seconds always present, no offset invented.
        let time_only = obj(vec![
            ("type", Value::Str("string".into())),
            ("format", Value::Str("time".into())),
        ]);
        assert_eq!(
            r.repair_value(Value::Str("14:30".into()), &time_only, "$")
                .unwrap(),
            Value::Str("14:30:00".into())
        );
        assert_eq!(
            r.repair_value(Value::Str("14:30:00".into()), &time_only, "$")
                .unwrap(),
            Value::Str("14:30:00".into())
        );
        // The uuid format: shape-gated lowercase.
        let uuid = obj(vec![
            ("type", Value::Str("string".into())),
            ("format", Value::Str("uuid".into())),
        ]);
        assert_eq!(
            r.repair_value(
                Value::Str("A1B2C3D4-0000-1111-2222-333344445555".into()),
                &uuid,
                "$"
            )
            .unwrap(),
            Value::Str("a1b2c3d4-0000-1111-2222-333344445555".into())
        );
        // Non-uuid strings pass through untouched.
        assert_eq!(
            r.repair_value(Value::Str("not a uuid".into()), &uuid, "$")
                .unwrap(),
            Value::Str("not a uuid".into())
        );

        // RFC 3339 leap seconds (:60) must never be clamped backward to :59.
        for (input, expected) in [
            ("2016-12-31T23:59:60Z", "2016-12-31T23:59:60Z"),
            ("2024-12-31T23:59:60+00:00", "2024-12-31T23:59:60Z"),
            ("2024-12-31T18:59:60-05:00", "2024-12-31T23:59:60Z"),
            ("2024-12-31T23:59:60.5Z", "2024-12-31T23:59:60.5Z"),
            ("2024-12-31T23:59:60.500+00:00", "2024-12-31T23:59:60.5Z"),
            ("2024-12-31T23:59:60-05:00", "2024-12-31T23:59:60-05:00"),
            ("2024-12-31 23:59:60", "2024-12-31T23:59:60"),
            ("2024-12-31T23:59:61Z", "2024-12-31T23:59:61Z"),
        ] {
            assert_eq!(
                r.repair_value(Value::Str(input.into()), &datetime, "$")
                    .unwrap(),
                Value::Str(expected.into()),
                "date-time leap second case: {input}"
            );
        }
        for (input, expected) in [("23:59:60", "23:59:60"), ("23:59:61", "23:59:61")] {
            assert_eq!(
                r.repair_value(Value::Str(input.into()), &time_only, "$")
                    .unwrap(),
                Value::Str(expected.into()),
                "time leap second case: {input}"
            );
        }
    }

    #[test]
    fn comma_split_and_pattern_subset() {
        let schema = obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![(
                    "items",
                    obj(vec![
                        ("type", Value::Str("array".into())),
                        ("items", obj(vec![("type", Value::Str("integer".into()))])),
                    ]),
                )]),
            ),
            ("required", Value::Array(vec![Value::Str("items".into())])),
        ]);
        let std = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        // Upstream's wrap fails the items schema; the split wins.
        assert_eq!(
            std.repair_value(
                obj(vec![("items", Value::Str("1, 2, 3".into()))]),
                &schema,
                "$"
            )
            .unwrap(),
            obj(vec![(
                "items",
                Value::Array(vec![Value::Int(1), Value::Int(2), Value::Int(3)])
            )])
        );
        // Without commas upstream's wrap stands (parity): a single string
        // that cannot coerce to the items schema raises, exactly like
        // upstream.
        assert_eq!(
            std.repair_value(
                obj(vec![("items", Value::Str("not json".into()))]),
                &schema,
                "$"
            )
            .unwrap_err(),
            "Expected integer at $.items[0]."
        );
        let patterns = obj(vec![("^pre", obj(vec![])), ("a.c", obj(vec![]))]);
        let (matched, unsupported) = match_pattern_properties(&patterns, "prefix");
        assert_eq!(matched.len(), 1);
        assert_eq!(unsupported, vec!["a.c"]);
        assert_eq!(
            normalize_missing_values(Value::Missing).unwrap(),
            Value::Str(String::new())
        );
    }

    #[test]
    fn fuzzy_key_index_bounds_candidates_and_preserves_remaps_on_wide_schemas() {
        let mut props: Vec<(String, Value)> = (0..200)
            .map(|i| {
                (
                    format!("field_{i:04}"),
                    obj(vec![("type", Value::Str("integer".into()))]),
                )
            })
            .collect();
        props.push((
            "user_email".to_string(),
            obj(vec![("type", Value::Str("string".into()))]),
        ));
        let schema = obj(vec![
            ("type", Value::Str("object".into())),
            ("properties", Value::Object(props)),
            ("additionalProperties", Value::Bool(false)),
        ]);
        let config = object_schema_config(&schema);
        // Every unknown key query is strictly capped at FUZZY_CANDIDATE_CAP.
        let crowded = config.fuzzy_candidates("field_9999");
        assert!(crowded.candidates.len() <= FUZZY_CANDIDATE_CAP);
        assert!(crowded.any_truncated);

        // A unique namespace typo still finds its exact target from a complete
        // bucket and remaps cleanly even on a >FUZZY_LINEAR_MAX schema.
        let unique = config.fuzzy_candidates("user_emial");
        assert!(!unique.any_truncated);
        assert!(!unique.complete_cap_hit);
        assert!(
            unique
                .candidates
                .iter()
                .any(|c| { c.from_complete_bucket && config.properties[c.slot].0 == "user_email" })
        );

        let r = SchemaRepairer::new(schema.clone(), false, true, NumericLocale::Auto).unwrap();
        let out = r
            .repair_value(
                obj(vec![
                    ("user_emial", Value::Str("a@b.c".into())),
                    ("Field-0042", Value::Int(7)),
                    ("unk_9999", Value::Int(1)),
                ]),
                &schema,
                "$",
            )
            .unwrap();
        assert_eq!(
            out,
            obj(vec![
                ("field_0042", Value::Int(7)),
                ("user_email", Value::Str("a@b.c".into())),
            ])
        );
    }

    #[test]
    fn wide_schema_crowded_prefix_does_not_veto_clear_winner_and_handles_short_keys() {
        for sibling_count in [16usize, 17, 30] {
            let mut props: Vec<(String, Value)> = (0..70)
                .map(|i| {
                    (
                        format!("unrelated_{i:02}"),
                        obj(vec![("type", Value::Str("integer".into()))]),
                    )
                })
                .collect();
            // Put the other `is_*` siblings BEFORE `is_active` so schema-order
            // truncation on Prefix2("is")/Prefix3("is_") would have evicted
            // `is_active` without finer signatures.
            for i in 0..(sibling_count - 1) {
                props.push((
                    format!("is_flag_{i:02}"),
                    obj(vec![("type", Value::Str("boolean".into()))]),
                ));
            }
            props.push((
                "is_active".to_string(),
                obj(vec![("type", Value::Str("boolean".into()))]),
            ));
            props.push((
                "ab".to_string(),
                obj(vec![("type", Value::Str("string".into()))]),
            ));
            let schema = obj(vec![
                ("type", Value::Str("object".into())),
                ("properties", Value::Object(props)),
                ("additionalProperties", Value::Bool(false)),
            ]);
            let r = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
            let out = r
                .repair_value(
                    obj(vec![
                        ("is_actve", Value::Bool(true)),
                        ("a", Value::Str("ok".into())),
                    ]),
                    &schema,
                    "$",
                )
                .unwrap();
            assert_eq!(
                out,
                obj(vec![
                    ("is_active", Value::Bool(true)),
                    ("ab", Value::Str("ok".into())),
                ]),
                "sibling_count={sibling_count} dropped or failed to remap clear winner"
            );
        }
    }

    #[test]
    fn wide_schema_unknown_keys_and_suggest_scan_stay_bounded_and_accurate() {
        let n = 400usize;
        let props: Vec<(String, Value)> = (0..n)
            .map(|i| {
                (
                    format!("property_{i:06}"),
                    obj(vec![("type", Value::Str("integer".into()))]),
                )
            })
            .collect();

        // Permissive wide schema + recording: suggest_scan still suggests for
        // every near-miss key while evaluating only O(1) candidates per key.
        let permissive = obj(vec![
            ("type", Value::Str("object".into())),
            ("properties", Value::Object(props.clone())),
            ("additionalProperties", Value::Bool(true)),
        ]);
        let near_miss = Value::Object(
            (0..n)
                .map(|i| (format!("propertx_{i:06}"), Value::Int(i as i64)))
                .collect(),
        );
        let rec =
            SchemaRepairer::new(permissive.clone(), false, true, NumericLocale::Auto).unwrap();
        rec.suggest_scan(&near_miss, &permissive, "$", 0);
        let hints = rec.take_diagnostics();
        assert_eq!(hints.len(), n);
        assert!(hints.iter().all(|d| d.action == "suggest"));

        // Strict additionalProperties=false with disjoint unknown keys drops
        // every unknown key cleanly without quadratic comparison blowup.
        let strict = obj(vec![
            ("type", Value::Str("object".into())),
            ("properties", Value::Object(props)),
            ("additionalProperties", Value::Bool(false)),
        ]);
        let disjoint = Value::Object(
            (0..n)
                .map(|i| (format!("unk_{i:06}"), Value::Int(i as i64)))
                .collect(),
        );
        let r = SchemaRepairer::new(strict.clone(), false, false, NumericLocale::Auto).unwrap();
        assert_eq!(r.repair_value(disjoint, &strict, "$").unwrap(), obj(vec![]));
    }

    #[test]
    fn load_json_string_container_honors_the_deadline_and_preserves_invalid_fallthrough() {
        let expired = std::time::Instant::now() - std::time::Duration::from_millis(10);

        // Valid double-serialized array: must abort via loads_strict_with_deadline
        // when the repairer's deadline is expired (salvage=false).
        let arr_schema = obj(vec![("type", Value::Str("array".into()))]);
        let mut arr_rep =
            SchemaRepairer::new(arr_schema.clone(), false, false, NumericLocale::Auto).unwrap();
        arr_rep.set_deadline(expired, 1.0);
        let arr_text = format!("[{}0]", "0,".repeat(1024));
        let err = arr_rep
            .repair_value(Value::Str(arr_text.clone()), &arr_schema, "$")
            .expect_err("expired deadline must abort strict double-serialized array unwrap");
        assert!(
            err.starts_with(DEADLINE_TAG),
            "expected deadline abort for double-serialized array, got: {err:?}"
        );

        // Valid double-serialized object: same metered strict unwrap.
        let obj_schema = obj(vec![("type", Value::Str("object".into()))]);
        let mut obj_rep =
            SchemaRepairer::new(obj_schema.clone(), false, false, NumericLocale::Auto).unwrap();
        obj_rep.set_deadline(expired, 1.0);
        let mut obj_text = String::from("{");
        for i in 0..1024 {
            if i > 0 {
                obj_text.push(',');
            }
            obj_text.push_str(&format!("\"k{i}\":{i}"));
        }
        obj_text.push('}');
        let err = obj_rep
            .repair_value(Value::Str(obj_text), &obj_schema, "$")
            .expect_err("expired deadline must abort strict double-serialized object unwrap");
        assert!(
            err.starts_with(DEADLINE_TAG),
            "expected deadline abort for double-serialized object, got: {err:?}"
        );

        // Ordinary invalid JSON string under a live budget falls through cleanly
        // (not recolored as a timeout).
        let mut live_rep =
            SchemaRepairer::new(obj_schema.clone(), false, false, NumericLocale::Auto).unwrap();
        live_rep.set_deadline(std::time::Instant::now(), 60_000.0);
        let invalid_err = live_rep
            .repair_value(Value::Str("not json".into()), &obj_schema, "$")
            .expect_err("non-container string under object schema still raises schema error");
        assert!(
            !invalid_err.starts_with(DEADLINE_TAG),
            "invalid JSON fall-through must not surface as a deadline error: {invalid_err:?}"
        );

        // Generous budget unwraps the valid array container identically to unbounded.
        let mut gen_rep =
            SchemaRepairer::new(arr_schema.clone(), false, false, NumericLocale::Auto).unwrap();
        gen_rep.set_deadline(std::time::Instant::now(), 60_000.0);
        let unwrapped = gen_rep
            .repair_value(Value::Str(arr_text), &arr_schema, "$")
            .expect("generous deadline must unwrap valid double-serialized array");
        assert!(matches!(unwrapped, Value::Array(items) if items.len() == 1025));
    }

    fn schema_child<'a>(value: &'a Value, key: &str) -> &'a Value {
        let Value::Object(entries) = value else {
            panic!("expected an object while reading {key}");
        };
        &entries
            .iter()
            .find(|(entry_key, _)| entry_key == key)
            .unwrap_or_else(|| panic!("missing schema key {key}"))
            .1
    }

    fn cached_schema() -> Value {
        obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    (
                        "item",
                        obj(vec![("$ref", Value::Str("#/$defs/Item".into()))]),
                    ),
                    (
                        "label",
                        obj(vec![
                            ("type", Value::Str("string".into())),
                            ("maxLength", Value::Int(4)),
                        ]),
                    ),
                ]),
            ),
            ("required", Value::Array(vec![Value::Str("item".into())])),
            (
                "$defs",
                obj(vec![(
                    "Item",
                    obj(vec![
                        ("type", Value::Str("integer".into())),
                        ("minimum", Value::Int(1)),
                    ]),
                )]),
            ),
        ])
    }

    fn valid_cached_value() -> Value {
        obj(vec![
            ("item", Value::Int(2)),
            ("label", Value::Str("ok".into())),
        ])
    }

    fn guided_date_schema() -> Value {
        let date = || {
            obj(vec![
                ("type", Value::Str("string".into())),
                ("format", Value::Str("date".into())),
            ])
        };
        obj(vec![
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    ("prop_date", date()),
                    (
                        "rows",
                        obj(vec![
                            ("type", Value::Str("array".into())),
                            ("items", date()),
                        ]),
                    ),
                ]),
            ),
            ("patternProperties", obj(vec![("^p_", date())])),
            ("additionalProperties", date()),
        ])
    }

    fn guided_date_nodes(root: &Value) -> [&Value; 4] {
        let props = schema_child(root, "properties");
        [
            schema_child(props, "prop_date"),
            schema_child(schema_child(props, "rows"), "items"),
            schema_child(schema_child(root, "patternProperties"), "^p_"),
            schema_child(root, "additionalProperties"),
        ]
    }

    fn guided_date_value() -> Value {
        let canonical = Value::Str("2024-03-15".into());
        obj(vec![
            ("prop_date", canonical.clone()),
            ("rows", Value::Array(vec![canonical.clone()])),
            ("p_a", canonical.clone()),
            ("extra", canonical),
        ])
    }

    #[test]
    fn root_and_direct_subschema_validations_use_the_precompiled_caches_across_moves() {
        use crate::json_repair::parser::Parser;

        let schema = cached_schema();
        let r = SchemaRepairer::new(schema.clone(), false, false, NumericLocale::Auto).unwrap();
        let root = r.root_handle();
        let value = valid_cached_value();

        assert!(r.is_valid(&value, root.as_ref()));
        r.validate(&value, root.as_ref()).unwrap();
        assert!(r.sub_validators.borrow().is_empty());
        assert!(r.transient_validators.borrow().is_empty());

        let item_def = schema_child(schema_child(root.as_ref(), "$defs"), "Item");
        let label = schema_child(schema_child(root.as_ref(), "properties"), "label");
        let item_key = std::ptr::from_ref(item_def) as usize;
        let label_key = std::ptr::from_ref(label) as usize;
        for key in [item_key, label_key] {
            assert!(r.root_addresses.binary_search(&key).is_ok());
        }
        assert!(r.is_valid(&Value::Int(2), item_def));
        assert!(!r.is_valid(&Value::Int(0), item_def));
        assert!(r.validate(&Value::Int(0), item_def).is_err());
        assert!(r.is_valid(&Value::Str("ok".into()), label));
        assert!(!r.is_valid(&Value::Str("too long".into()), label));
        assert!(r.transient_validators.borrow().is_empty());
        assert_eq!(r.sub_validators.borrow().len(), 2);
        for key in [item_key, label_key] {
            assert!(r.sub_validators.borrow().contains_key(&key));
        }
        let item_validator = r.sub_validators.borrow().get(&item_key).cloned().unwrap();
        let label_validator = r.sub_validators.borrow().get(&label_key).cloned().unwrap();

        // The parser path takes the repairer by value, runs its own moves,
        // and returns it for final validation. Every address and cache must
        // survive those moves unchanged.
        let mut parser = Parser::new("{\"item\": 2, \"label\": \"ok\"}", false, Some(r));
        let parsed = parser.parse_with_schema().unwrap();
        let r = parser.take_repairer().unwrap();
        let root_after = r.root_handle();
        assert!(Arc::ptr_eq(&root, &root_after));
        r.validate(&parsed, root_after.as_ref()).unwrap();
        let item_def_after = schema_child(schema_child(root_after.as_ref(), "$defs"), "Item");
        let label_after = schema_child(schema_child(root_after.as_ref(), "properties"), "label");
        assert_eq!(std::ptr::from_ref(item_def_after) as usize, item_key);
        assert_eq!(std::ptr::from_ref(label_after) as usize, label_key);
        assert!(r.is_valid(&Value::Int(2), item_def_after));
        assert!(!r.is_valid(&Value::Int(0), item_def_after));
        assert!(r.is_valid(&Value::Str("ok".into()), label_after));
        assert!(!r.is_valid(&Value::Str("too long".into()), label_after));
        assert!(r.transient_validators.borrow().is_empty());
        assert_eq!(r.sub_validators.borrow().len(), 2);
        assert!(Arc::ptr_eq(
            &item_validator,
            r.sub_validators.borrow().get(&item_key).unwrap()
        ));
        assert!(Arc::ptr_eq(
            &label_validator,
            r.sub_validators.borrow().get(&label_key).unwrap()
        ));
    }

    #[test]
    fn salvage_fragments_reuse_the_shared_root_handle_and_caches() {
        use crate::json_repair::parser::Parser;

        let salvage =
            SchemaRepairer::new(cached_schema(), true, false, NumericLocale::Auto).unwrap();
        let salvage_root = salvage.root_handle();
        let mut parser = Parser::new(
            "garbage {\"item\": 0} more {\"item\": 3}",
            false,
            Some(salvage),
        );
        let parsed = parser.parse_with_schema().unwrap();
        let r = parser.take_repairer().unwrap();
        assert_eq!(parsed, obj(vec![("item", Value::Int(3))]));
        assert!(Arc::ptr_eq(&salvage_root, &r.root_handle()));
        let item_def = schema_child(schema_child(salvage_root.as_ref(), "$defs"), "Item");
        assert!(r.is_valid(&Value::Int(3), item_def));
        assert!(!r.is_valid(&Value::Int(0), item_def));
        assert!(r.transient_validators.borrow().is_empty());
    }

    #[test]
    fn parser_guided_subschema_validations_use_the_root_address_cache() {
        use crate::json_repair::parser::Parser;
        use crate::json_schema_impl::{reset_transient_consult_count, transient_consult_count};

        reset_transient_consult_count();
        let r =
            SchemaRepairer::new(guided_date_schema(), false, false, NumericLocale::Auto).unwrap();
        let root_handle = r.root_handle();
        let raw = r#"{"prop_date": "March 15, 2024", "rows": ["March 15, 2024"], "p_a": "March 15, 2024", "extra": "March 15, 2024"}"#;
        let mut parser = Parser::new(raw, false, Some(r));
        let parsed = parser.parse_with_schema().unwrap();
        let r = parser.take_repairer().unwrap();
        assert_eq!(parsed, guided_date_value());
        assert_eq!(transient_consult_count(), 0);
        assert!(r.transient_validators.borrow().is_empty());
        for node in guided_date_nodes(root_handle.as_ref()) {
            let key = std::ptr::from_ref(node) as usize;
            assert!(
                r.sub_validators.borrow().contains_key(&key),
                "guided member, item, pattern, and additional subschemas must validate by root address"
            );
        }
        assert!(Arc::ptr_eq(&root_handle, &r.root_handle()));
    }

    #[test]
    fn repair_guided_subschema_validations_use_the_root_address_cache() {
        use crate::json_repair::{RepairConfig, repair};
        use crate::json_schema_impl::{reset_transient_consult_count, transient_consult_count};

        let schema = guided_date_schema();
        let valid = r#"{"prop_date": "March 15, 2024", "rows": ["March 15, 2024"], "p_a": "March 15, 2024", "extra": "March 15, 2024"}"#;
        let truncated = &valid[..valid.len() - 1];
        for (raw, skip_json_loads) in [(valid, false), (truncated, true)] {
            reset_transient_consult_count();
            let cfg = RepairConfig {
                schema: Some(schema.clone()),
                skip_json_loads,
                ..RepairConfig::default()
            };
            let (repaired, _) = repair(raw, &cfg).unwrap();
            assert_eq!(repaired, guided_date_value());
            assert_eq!(transient_consult_count(), 0);
        }
    }

    #[test]
    fn synthesized_type_union_branches_are_reused_and_keep_distinct_validators() {
        use crate::json_schema_impl::{reset_transient_consult_count, transient_consult_count};

        reset_transient_consult_count();
        let schema = obj(vec![
            (
                "type",
                Value::Array(vec![
                    Value::Str("string".into()),
                    Value::Str("integer".into()),
                ]),
            ),
            ("maxLength", Value::Int(1)),
        ]);
        let r = SchemaRepairer::new(schema, false, false, NumericLocale::Auto).unwrap();
        let root = r.root_handle();
        let string_branch = r.synthesized_branch(root.as_ref(), "string");
        let string_again = r.synthesized_branch(root.as_ref(), "string");
        let integer_branch = r.synthesized_branch(root.as_ref(), "integer");
        assert!(Arc::ptr_eq(&string_branch, &string_again));
        assert!(!Arc::ptr_eq(&string_branch, &integer_branch));
        assert!(r.is_valid(&Value::Str("x".into()), string_branch.as_ref()));
        assert!(!r.is_valid(&Value::Str("toolong".into()), string_branch.as_ref()));
        assert!(r.is_valid(&Value::Int(42), integer_branch.as_ref()));
        assert_eq!(
            r.repair_value(Value::Int(42), root.as_ref(), "$").unwrap(),
            Value::Int(42)
        );
        assert_eq!(
            r.repair_value(Value::Str("x".into()), root.as_ref(), "$")
                .unwrap(),
            Value::Str("x".into())
        );
        assert!(
            r.repair_value(Value::Str("toolong".into()), root.as_ref(), "$")
                .is_err()
        );
        assert_eq!(transient_consult_count(), 0);
    }

    #[test]
    fn unsupported_type_union_members_fail_without_synthesizing_branches() {
        reset_synthesized_branch_build_count();
        let kinds: Vec<Value> = (0..64)
            .map(|index| Value::Str(format!("unsupported_{index}")))
            .collect();
        let schema = obj(vec![("type", Value::Array(kinds))]);
        let r = SchemaRepairer::new(schema, false, false, NumericLocale::Auto).unwrap();
        let root = r.root_handle();

        assert_eq!(
            r.repair_value(Value::Int(1), root.as_ref(), "$"),
            Err("Unsupported schema type unsupported_63 at $.".into())
        );
        assert!(
            r.synthesized_branches.borrow().is_empty(),
            "unsupported type names must not retain deep-cloned branches"
        );
        assert_eq!(
            synthesized_branch_build_count(),
            0,
            "unsupported type names must fail coercion without cloning a schema branch"
        );

        reset_synthesized_branch_build_count();
        assert_eq!(
            r.repair_value(Value::Missing, root.as_ref(), "$"),
            Err("Cannot infer missing value at $.".into())
        );
        assert_eq!(
            synthesized_branch_build_count(),
            0,
            "unsupported type names must fail missing-value filling without cloning a schema branch"
        );
    }

    #[test]
    fn draft07_root_and_subschema_keep_tuple_items_and_dependencies() {
        let draft7 = obj(vec![
            (
                "$schema",
                Value::Str("http://json-schema.org/draft-07/schema#".into()),
            ),
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    (
                        "seq",
                        obj(vec![
                            ("type", Value::Str("array".into())),
                            (
                                "items",
                                Value::Array(vec![
                                    obj(vec![("type", Value::Str("integer".into()))]),
                                    obj(vec![("type", Value::Str("string".into()))]),
                                ]),
                            ),
                            ("additionalItems", Value::Bool(false)),
                        ]),
                    ),
                    (
                        "credit_card",
                        obj(vec![("type", Value::Str("integer".into()))]),
                    ),
                    (
                        "billing_address",
                        obj(vec![("type", Value::Str("string".into()))]),
                    ),
                ]),
            ),
            (
                "dependencies",
                obj(vec![(
                    "credit_card",
                    Value::Array(vec![Value::Str("billing_address".into())]),
                )]),
            ),
        ]);
        let r = SchemaRepairer::new(draft7, false, false, NumericLocale::Auto).unwrap();
        let root = r.root_handle();
        let tuple = |items: Vec<Value>| {
            obj(vec![
                ("seq", Value::Array(items)),
                ("credit_card", Value::Int(1)),
                ("billing_address", Value::Str("x".into())),
            ])
        };
        assert!(r.is_valid(
            &tuple(vec![Value::Int(1), Value::Str("x".into())]),
            root.as_ref()
        ));
        assert!(!r.is_valid(&tuple(vec![Value::Int(1), Value::Int(2)]), root.as_ref()));
        assert!(!r.is_valid(
            &tuple(vec![
                Value::Int(1),
                Value::Str("x".into()),
                Value::Bool(true)
            ]),
            root.as_ref()
        ));
        assert!(!r.is_valid(&obj(vec![("credit_card", Value::Int(1))]), root.as_ref()));
        assert!(r.is_valid(
            &obj(vec![
                ("credit_card", Value::Int(1)),
                ("billing_address", Value::Str("x".into())),
            ]),
            root.as_ref()
        ));

        let seq = schema_child(schema_child(root.as_ref(), "properties"), "seq");
        assert!(r.is_valid(
            &Value::Array(vec![Value::Int(1), Value::Str("x".into())]),
            seq
        ));
        assert!(!r.is_valid(&Value::Array(vec![Value::Int(1), Value::Int(2)]), seq));
        assert!(!r.is_valid(
            &Value::Array(vec![
                Value::Int(1),
                Value::Str("x".into()),
                Value::Bool(true)
            ]),
            seq
        ));
        assert!(r.transient_validators.borrow().is_empty());

        // Without an explicit declaration the crate default is 2020-12,
        // where tuple items still normalizes to prefixItems.
        let implicit = obj(vec![
            ("type", Value::Str("array".into())),
            (
                "items",
                Value::Array(vec![
                    obj(vec![("type", Value::Str("integer".into()))]),
                    obj(vec![("type", Value::Str("string".into()))]),
                ]),
            ),
            ("additionalItems", Value::Bool(false)),
        ]);
        let r = SchemaRepairer::new(implicit, false, false, NumericLocale::Auto).unwrap();
        let implicit_root = r.root_handle();
        assert!(r.is_valid(
            &Value::Array(vec![Value::Int(1), Value::Str("x".into())]),
            implicit_root.as_ref()
        ));
        assert!(!r.is_valid(
            &Value::Array(vec![
                Value::Int(1),
                Value::Str("x".into()),
                Value::Bool(true)
            ]),
            implicit_root.as_ref()
        ));
    }

    #[test]
    fn embedded_resource_subschemas_inherit_their_resource_draft() {
        let root = obj(vec![
            (
                "$schema",
                Value::Str("https://json-schema.org/draft/2020-12/schema".into()),
            ),
            (
                "anyOf",
                Value::Array(vec![obj(vec![
                    ("$id", Value::Str("urn:example:embedded-draft04".into())),
                    (
                        "$schema",
                        Value::Str("http://json-schema.org/draft-04/schema#".into()),
                    ),
                    ("type", Value::Str("object".into())),
                    (
                        "properties",
                        obj(vec![(
                            "count",
                            obj(vec![
                                ("type", Value::Str("integer".into())),
                                ("minimum", Value::Int(5)),
                                ("exclusiveMinimum", Value::Bool(true)),
                            ]),
                        )]),
                    ),
                ])]),
            ),
        ]);
        let r = SchemaRepairer::new(root, false, false, NumericLocale::Auto).unwrap();
        let root = r.root_handle();
        let Value::Array(branches) = schema_child(root.as_ref(), "anyOf") else {
            panic!("expected anyOf branches");
        };
        let embedded = &branches[0];
        let count = schema_child(schema_child(embedded, "properties"), "count");

        assert!(r.is_valid(&Value::Int(6), count));
        assert!(!r.is_valid(&Value::Int(5), count));
        assert!(r.transient_validators.borrow().is_empty());
    }

    #[test]
    fn draft04_root_and_subschema_keep_boolean_exclusive_minimum_and_dependencies() {
        let draft4 = obj(vec![
            (
                "$schema",
                Value::Str("http://json-schema.org/draft-04/schema#".into()),
            ),
            ("type", Value::Str("object".into())),
            (
                "properties",
                obj(vec![
                    (
                        "count",
                        obj(vec![
                            ("type", Value::Str("integer".into())),
                            ("minimum", Value::Int(5)),
                            ("exclusiveMinimum", Value::Bool(true)),
                        ]),
                    ),
                    (
                        "credit_card",
                        obj(vec![("type", Value::Str("integer".into()))]),
                    ),
                    (
                        "billing_address",
                        obj(vec![("type", Value::Str("string".into()))]),
                    ),
                ]),
            ),
            (
                "dependencies",
                obj(vec![(
                    "credit_card",
                    Value::Array(vec![Value::Str("billing_address".into())]),
                )]),
            ),
        ]);
        let r = SchemaRepairer::new(draft4, false, false, NumericLocale::Auto).unwrap();
        let root = r.root_handle();
        assert!(r.is_valid(&obj(vec![("count", Value::Int(6))]), root.as_ref()));
        assert!(!r.is_valid(&obj(vec![("count", Value::Int(5))]), root.as_ref()));
        assert!(!r.is_valid(&obj(vec![("credit_card", Value::Int(1))]), root.as_ref()));
        assert!(r.is_valid(
            &obj(vec![
                ("credit_card", Value::Int(1)),
                ("billing_address", Value::Str("x".into())),
            ]),
            root.as_ref()
        ));
        let count = schema_child(schema_child(root.as_ref(), "properties"), "count");
        assert!(r.is_valid(&Value::Int(6), count));
        assert!(!r.is_valid(&Value::Int(5), count));
        assert!(r.transient_validators.borrow().is_empty());
    }
}
