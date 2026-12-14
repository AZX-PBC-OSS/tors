//! The sensitive-key matcher behind `tors.CompiledKeyMatcher`, re-exported
//! through `redactor_impl` so `tors::redactor_impl` stays the sole public
//! module path.
//!
//! One aho-corasick automaton over the registered keys, canonicalized once at
//! compilation (ASCII or Unicode simple case folding, optional synthetic
//! separator equivalence), answers "which registered key is sensitive here?"
//! in the WFA/Cennan metadata-key shape. Candidate ranking, camelCase boundary
//! splitting, and folded-span mapping live here because they exist only to
//! make that one answer.

use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};

use crate::casefold_table;
use crate::limit_impl;
use crate::redactor_error::{MAX_SPEC_BYTES, RedactorError, Result};

/// The most keys (`keys` + `exact_keys`) one compiled key matcher may carry.
pub const MAX_KEY_MATCHER_KEYS: usize = 4096;
/// The most pattern/separator bytes one compiled key matcher may carry.
pub const MAX_KEY_MATCHER_BYTES: usize = MAX_SPEC_BYTES;

/// Internal canonical separator: `0xFF` cannot occur in valid UTF-8, so ASCII
/// case folding cannot confuse a synthetic separator with a literal letter.
const KEY_MATCHER_SEPARATOR_SENTINEL: u8 = 0xFF;

/// A compiled sensitive-key matcher: the WFA/Cennan shape, where the
/// question is "is this metadata key sensitive?" over dotted paths.
pub struct CompiledKeyMatcher {
    /// The registered `keys` in their original spelling, returned by
    /// [`Self::matching_key`].
    keys: Vec<String>,
    /// The registered `keys` index behind each automaton pattern id:
    /// canonically identical spellings share one pattern and retain every
    /// registration for literal-spelling resolution.
    groups: Vec<KeyGroup>,
    /// One ranked-search automaton over the canonicalized `keys`, built only
    /// for standalone matchers; `None` for an `exact_keys`-only matcher and
    /// for `kv` rules, which use `kv_substring_automaton` or `kv_suffix_trie`.
    automaton: Option<AhoCorasick>,
    /// The leftmost-longest automaton a `kv` substring lookup searches once.
    /// The standalone matcher needs every overlapping hit for its documented
    /// candidate ranking; the delimiter-shaped question needs only the winner.
    kv_substring_automaton: Option<AhoCorasick>,
    /// Flat CSR reversed byte trie for `kv` exact/segment suffix lookups.
    /// Walking backwards from a delimiter visits at most the matched suffix
    /// depth in O(K) instead of enumerating nested prefixes in O(K^2).
    kv_suffix_trie: Option<SuffixTrie>,
    /// Whole-input patterns, matched literally: never camel-split and never
    /// separator-canonicalized. The configured case folding still applies.
    exact_keys: Vec<String>,
    /// Indices into `exact_keys` ordered by literal spelling under the
    /// configured case folding, then registration index, for
    /// allocation-free binary search in `exact_hit`.
    exact_by_spelling: Vec<usize>,
    /// Which engine flavor built this matcher (`Standalone` vs `Kv`).
    flavor: KeyMatcherFlavor,
    mode: KeyMode,
    /// Bitmask over ASCII bytes (`0..128`) for O(1) separator lookup; when
    /// case folding is on, ASCII letters populate both case bits.
    separator_mask: u128,
    /// The internal separator sentinel when `separator_equivalence` is on;
    /// `None` when it is off, so no byte is ever synthesized into a haystack.
    canonical_separator: Option<u8>,
    /// How keys and separator letters are case-compared.
    case_matching: CaseMatching,
    split_camel_case: bool,
    /// Does a canonical pattern carry the canonical separator? Only then can a
    /// camelCase boundary line up with a separator inside a pattern, which is
    /// the one thing the camel-canonicalized second pass exists for.
    has_multi_segment_keys: bool,
    /// Characters appearing in registered keys outside the key-continuation
    /// class (excluding the delimiters `=`/`:`, whitespace, quotes, and
    /// backslash), so a non-ASCII or punctuated key keeps its own token in the
    /// `substring` token walk instead of being cut at a byte the ASCII class
    /// rejects.
    token_extra_chars: Vec<char>,
    /// The folded registered vocabulary a Unicode `substring` token walk
    /// recognizes. A scalar such as `ſ` belongs to the token when its folded
    /// form (`s`) occurs in a registered key, even if the raw key is ASCII.
    /// Empty outside Unicode KV substring scans.
    token_folded_chars: HashSet<char>,
}

/// [`CompiledKeyMatcher`]'s match modes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyMode {
    Exact,
    Segment,
    Substring,
}

impl KeyMode {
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

/// How [`CompiledKeyMatcher`] folds case when `case_insensitive` is enabled.
///
/// [`Self::Unicode`] folds every scalar by Unicode 17.0.0 simple case folding
/// (`CaseFolding.txt` statuses `C` and `S`) plus the `U+0130`/`U+0131` to `i`
/// tailoring CPython's `re.IGNORECASE` applies: `ſ`/`s`, `K`/`k`, `İ`/`i`,
/// `ı`/`i`, and every Cyrillic, Greek, and Latin Extended pair match, while
/// full folding is excluded (`ß` does not match `ss`, `ﬁ` does not match
/// `fi`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyCaseFold {
    /// Fold ASCII `A-Z` to `a-z` only (the default).
    #[default]
    Ascii,
    /// Fold every Unicode scalar by Unicode 17.0.0 simple case folding (`C`
    /// and `S`) plus CPython `re.IGNORECASE`'s Turkish-I tailoring (`U+0130`
    /// `İ` and `U+0131` `ı` both fold to `'i'`).
    Unicode,
}

impl KeyCaseFold {
    pub const NAMES: [&'static str; 2] = [Self::Ascii.as_str(), Self::Unicode.as_str()];

    /// This fold's portable name, the spelling the JSON and Python surfaces take.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ascii => "ascii",
            Self::Unicode => "unicode",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "ascii" => Self::Ascii,
            "unicode" => Self::Unicode,
            _ => return None,
        })
    }
}

/// [`CompiledKeyMatcher`]'s closed case-comparison states, derived once at
/// compilation from `case_insensitive` and `case_fold`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CaseMatching {
    Sensitive,
    AsciiInsensitive,
    UnicodeInsensitive,
}

/// [`CompiledKeyMatcher::compile_with_options`]'s configuration. Start from
/// [`KeyMatcherOptions::default`] and assign the fields you want to change so
/// future additive options stay backwards-compatible.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub struct KeyMatcherOptions {
    /// How a registered key may sit inside a metadata key.
    pub mode: KeyMode,
    /// The ASCII bytes that separate segments (a dotted path's `.`, a header
    /// name's `-`, an environment name's `_`).
    pub separators: String,
    /// Compare keys (and any ASCII letters in `separators`)
    /// case-insensitively.
    pub case_insensitive: bool,
    /// Which case-folding alphabet `case_insensitive` uses. [`KeyCaseFold::Unicode`]
    /// with `case_insensitive: false` is refused at compilation.
    pub case_fold: KeyCaseFold,
    /// Treat an ASCII camelCase boundary (`L -> U`, `D -> U`, `U -> UL`) as a
    /// virtual separator, so `api` matches the middle of `userApiKey`.
    pub split_camel_case: bool,
    /// Treat every separator byte as the same separator: in `exact` mode a
    /// registered `api_key` matches whole-key spellings `api-key` and
    /// `api.key`, while in `segment` mode it also matches prefixed spellings
    /// such as `x-api-key` and `x.api.key`. Applies to `exact` and `segment`
    /// matching; `substring` matches at any offset, where a separator spelling
    /// carries no boundary meaning, so it is refused there.
    pub separator_equivalence: bool,
}

impl Default for KeyMatcherOptions {
    fn default() -> Self {
        Self {
            mode: KeyMode::Segment,
            separators: "._-".to_owned(),
            case_insensitive: true,
            case_fold: KeyCaseFold::Ascii,
            split_camel_case: false,
            separator_equivalence: false,
        }
    }
}

/// What a [`LimitedKeyMatcher`] answers for a query past its
/// `max_input_chars` cap.
///
/// The two arms are the whole vocabulary: a key matcher never carries a
/// replacement, so there is no third spelling. [`Self::Match`] fails closed
/// for [`LimitedKeyMatcher::is_sensitive`] only; a matched key name cannot be
/// fabricated from a text that was never scanned, so
/// [`LimitedKeyMatcher::matching_key`] refuses under both arms.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum KeyMatcherLimitPolicy {
    /// Refuse the query with the input-limit refusal.
    #[default]
    Throw,
    /// Answer `is_sensitive` with `true` without scanning the key.
    Match,
}

impl KeyMatcherLimitPolicy {
    /// The closed set of spellings the portable and Python surfaces accept.
    pub const NAMES: [&'static str; 2] = [Self::Throw.as_str(), Self::Match.as_str()];

    /// This policy's portable name, the spelling the JSON and Python surfaces
    /// take.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Throw => "throw",
            Self::Match => "match",
        }
    }

    /// The policy a portable or Python spelling names, or `None` for an
    /// unknown one.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "throw" => Self::Throw,
            "match" => Self::Match,
            _ => return None,
        })
    }

    /// The fire predicate's answer for a key past the cap, decided before the
    /// key is scanned: refuse, or fail closed with `true`.
    pub(crate) fn overflow_is_sensitive(self, max: usize) -> Result<bool> {
        match self {
            Self::Throw => Err(RedactorError::input_limit_exceeded(max)),
            Self::Match => Ok(true),
        }
    }
}

/// Which engine flavor a compilation builds for. `Standalone` builds the
/// whole-key `automaton`; `Kv` builds only the delimiter-loop indexes
/// (`kv_suffix_trie` for exact/segment matching, `kv_substring_automaton` for
/// substring matching).
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyMatcherFlavor {
    Standalone,
    Kv,
}

/// Which spec budgets a compilation charges. The standalone matcher owns its
/// own key-count and byte caps; a `kv` rule's keys are charged by the redactor
/// spec that carries them, so its engine charges neither.
#[derive(Clone, Copy)]
struct SpecBudget {
    max_keys: Option<usize>,
    max_bytes: Option<usize>,
}

impl SpecBudget {
    fn standalone() -> Self {
        Self {
            max_keys: Some(MAX_KEY_MATCHER_KEYS),
            max_bytes: Some(MAX_KEY_MATCHER_BYTES),
        }
    }

    fn kv() -> Self {
        Self {
            max_keys: None,
            max_bytes: None,
        }
    }
}

/// One registered key ending exactly at a delimiter: where it starts in the
/// input's own bytes, and whether an ASCII camelCase boundary sits there (so a
/// `kv` key token can end at a virtual separator).
pub(crate) struct KvSuffixHit {
    pub start: usize,
    pub camel_boundary: bool,
}

impl CompiledKeyMatcher {
    /// Compile the matcher. At least one of `keys`/`exact_keys` must be
    /// non-empty, no entry may be empty, `segment` mode needs non-empty
    /// ASCII separators, and the spec must stay within [`MAX_KEY_MATCHER_KEYS`]
    /// and [`MAX_KEY_MATCHER_BYTES`].
    pub fn compile(
        keys: Vec<String>,
        exact_keys: Vec<String>,
        mode: KeyMode,
        separators: String,
        case_insensitive: bool,
    ) -> Result<Self> {
        Self::compile_with_options(
            keys,
            exact_keys,
            KeyMatcherOptions {
                mode,
                separators,
                case_insensitive,
                ..KeyMatcherOptions::default()
            },
        )
    }

    /// Compile the matcher, naming every segmentation the engine supports.
    ///
    /// `split_camel_case` widens where a `segment` match may start and end and
    /// is refused outside `segment` mode. `separator_equivalence`
    /// canonicalizes separators inside registered keys and in the query, so an
    /// `exact` match accepts any configured separator spelling of the whole
    /// input; it applies to `exact` and `segment` matching and is refused in
    /// `substring`, which matches at any offset and so gives a separator
    /// spelling no boundary meaning. A `segment` matcher may drop its
    /// separators entirely when it splits camelCase, and
    /// `separator_equivalence` needs at least one separator byte to fold the
    /// others into. `exact_keys` stay whole-input literals either way: neither
    /// flag camel-splits them or canonicalizes their separators.
    pub fn compile_with_options(
        keys: Vec<String>,
        exact_keys: Vec<String>,
        options: KeyMatcherOptions,
    ) -> Result<Self> {
        Self::compile_with(
            keys,
            exact_keys,
            options,
            KeyMatcherFlavor::Standalone,
            SpecBudget::standalone(),
        )
    }

    /// Compile the key engine a `kv` rule's delimiter loop asks its questions
    /// of, from the same vocabulary and with the same canonicalization,
    /// folding, camelCase, and separator semantics as
    /// [`Self::compile_with_options`].
    ///
    /// A `kv` rule is one field of a redactor spec, so its keys are charged
    /// against the redactor's own 64 KiB budget and it carries neither the
    /// standalone key-count cap nor a second byte charge.
    pub(crate) fn compile_for_kv(keys: Vec<String>, options: KeyMatcherOptions) -> Result<Self> {
        Self::compile_with(
            keys,
            Vec::new(),
            options,
            KeyMatcherFlavor::Kv,
            SpecBudget::kv(),
        )
    }

    fn compile_with(
        keys: Vec<String>,
        exact_keys: Vec<String>,
        options: KeyMatcherOptions,
        flavor: KeyMatcherFlavor,
        budget: SpecBudget,
    ) -> Result<Self> {
        let KeyMatcherOptions {
            mode,
            separators,
            case_insensitive,
            case_fold,
            split_camel_case,
            separator_equivalence,
        } = options;
        if !case_insensitive && case_fold == KeyCaseFold::Unicode {
            return Err(RedactorError::new(
                "case_fold=\"unicode\" requires case_insensitive=true",
            ));
        }
        let case_matching = match (case_insensitive, case_fold) {
            (false, _) => CaseMatching::Sensitive,
            (true, KeyCaseFold::Ascii) => CaseMatching::AsciiInsensitive,
            (true, KeyCaseFold::Unicode) => CaseMatching::UnicodeInsensitive,
        };
        if keys.is_empty() && exact_keys.is_empty() {
            return Err(RedactorError::new(
                "keys and exact_keys cannot both be empty",
            ));
        }
        let total_keys = keys.len().saturating_add(exact_keys.len());
        if budget.max_keys.is_some_and(|max| total_keys > max) {
            return Err(RedactorError::new(format!(
                "too many keys: {total_keys} (maximum {MAX_KEY_MATCHER_KEYS})"
            )));
        }
        let mut total_bytes = separators.len();
        for key in keys.iter().chain(exact_keys.iter()) {
            if key.is_empty() {
                return Err(RedactorError::new("key entries must be non-empty"));
            }
            total_bytes = total_bytes.saturating_add(key.len());
            if budget.max_bytes.is_some_and(|max| total_bytes > max) {
                return Err(RedactorError::new(format!(
                    "key matcher spec exceeds the {MAX_KEY_MATCHER_BYTES}-byte budget"
                )));
            }
        }
        if !separators.is_ascii() {
            return Err(RedactorError::new("separators must be ASCII"));
        }
        if split_camel_case && mode != KeyMode::Segment {
            return Err(RedactorError::new(
                "split_camel_case requires segment matching",
            ));
        }
        if separator_equivalence && !matches!(mode, KeyMode::Exact | KeyMode::Segment) {
            return Err(RedactorError::new(
                "separator_equivalence requires exact or segment matching",
            ));
        }
        if separator_equivalence && separators.is_empty() {
            return Err(RedactorError::new(
                "separator_equivalence requires non-empty separators",
            ));
        }
        if mode == KeyMode::Segment && separators.is_empty() && !split_camel_case {
            return Err(RedactorError::new(
                "separators must be non-empty for segment matching",
            ));
        }
        // Separator letters under case folding are one separator: the mask
        // carries both case bits so both spellings canonicalize the same way.
        let fold_separators = case_matching != CaseMatching::Sensitive;
        let separator_mask = separators.bytes().fold(0u128, |mask, byte| {
            if fold_separators {
                mask | (1u128 << byte.to_ascii_lowercase()) | (1u128 << byte.to_ascii_uppercase())
            } else {
                mask | (1u128 << byte)
            }
        });
        let canonical_separator = separator_equivalence.then_some(KEY_MATCHER_SEPARATOR_SENTINEL);
        let mut patterns: Vec<Vec<u8>> = Vec::with_capacity(keys.len());
        let mut groups: Vec<KeyGroup> = Vec::with_capacity(keys.len());
        let mut pattern_ids: HashMap<Vec<u8>, usize> = HashMap::with_capacity(keys.len());
        let mut has_multi_segment_keys = false;
        for (index, key) in keys.iter().enumerate() {
            // Fold first, then canonicalize separators: a folded scalar can be
            // a configured separator letter (`ſ` -> `s`, `K` -> `k`), and the
            // same order applies to the haystack, so registered and queried
            // spellings meet in one canonical space.
            let pattern = match case_matching {
                CaseMatching::Sensitive | CaseMatching::AsciiInsensitive => {
                    let mut pattern = key.as_bytes().to_vec();
                    if case_matching == CaseMatching::AsciiInsensitive {
                        pattern.make_ascii_lowercase();
                    }
                    pattern
                }
                CaseMatching::UnicodeInsensitive => {
                    let mut pattern = Vec::with_capacity(key.len());
                    for folded in key.chars().map(casefold_table::fold_char) {
                        if folded.is_ascii() {
                            pattern.push(folded as u8);
                        } else {
                            let mut utf8 = [0u8; 4];
                            pattern.extend_from_slice(folded.encode_utf8(&mut utf8).as_bytes());
                        }
                    }
                    pattern
                }
            };
            let pattern = match canonical_separator {
                Some(separator) => {
                    let mut canonical = pattern;
                    for byte in &mut canonical {
                        if is_separator_byte(separator_mask, *byte) {
                            *byte = separator;
                        }
                    }
                    // Only a real separator in the registered spelling may
                    // consume a synthetic separator in the camel pass.
                    has_multi_segment_keys |= canonical.contains(&separator);
                    canonical
                }
                None => pattern,
            };
            // Canonically identical spellings share one automaton pattern, so
            // no pattern id has an ambiguous owner and a match resolves to the
            // spelling actually present (see `resolve`).
            match pattern_ids.get(&pattern) {
                Some(&known) => groups[known].by_spelling.push(index),
                None => {
                    pattern_ids.insert(pattern.clone(), patterns.len());
                    patterns.push(pattern);
                    groups.push(KeyGroup {
                        by_spelling: vec![index],
                        first: index,
                    });
                }
            }
        }
        for group in &mut groups {
            group.by_spelling.sort_by(|&left, &right| {
                compare_spellings(&keys[left], &keys[right], case_matching).then(left.cmp(&right))
            });
        }
        let mut exact_by_spelling: Vec<usize> = (0..exact_keys.len()).collect();
        exact_by_spelling.sort_by(|&left, &right| {
            compare_spellings(&exact_keys[left], &exact_keys[right], case_matching)
                .then(left.cmp(&right))
        });
        let is_kv = flavor == KeyMatcherFlavor::Kv;
        let kv_substring = is_kv && mode == KeyMode::Substring;
        let kv_suffix = is_kv && mode != KeyMode::Substring;
        let automaton = if patterns.is_empty() || is_kv {
            None
        } else {
            let automaton = AhoCorasickBuilder::new()
                // Standard semantics report every occurrence, so the
                // tie-break sees the shorter candidates a leftmost-* engine
                // would hide.
                .match_kind(MatchKind::Standard)
                // Folding already lowercased the patterns; the automaton's
                // own ASCII insensitivity keeps an ASCII haystack unfolded,
                // which is what lets a Unicode matcher take the zero-heap
                // fast path for an ASCII key.
                .ascii_case_insensitive(case_matching != CaseMatching::Sensitive)
                // A dense DFA's transition table is sized for every byte in
                // every state; the contiguous NFA is the lean state machine
                // for the same language. The default auto-selector picks a
                // DFA for small pattern sets, so pin the kind explicitly.
                .kind(Some(AhoCorasickKind::ContiguousNFA))
                .build(&patterns)
                .map_err(|err| {
                    RedactorError::new(format!("could not build the key automaton: {err}"))
                })?;
            debug_assert_eq!(
                automaton.kind(),
                AhoCorasickKind::ContiguousNFA,
                "the key automaton is pinned to the contiguous NFA"
            );
            Some(automaton)
        };
        let kv_substring_automaton = if kv_substring {
            Some(
                AhoCorasickBuilder::new()
                    .match_kind(MatchKind::LeftmostLongest)
                    .ascii_case_insensitive(case_matching != CaseMatching::Sensitive)
                    .kind(Some(AhoCorasickKind::ContiguousNFA))
                    .build(&patterns)
                    .map_err(|err| {
                        RedactorError::new(format!("could not build the key automaton: {err}"))
                    })?,
            )
        } else {
            None
        };
        let kv_suffix_trie = if kv_suffix {
            Some(SuffixTrie::build(&patterns)?)
        } else {
            None
        };
        Ok(Self {
            token_extra_chars: if kv_substring {
                token_extra_chars(&keys)
            } else {
                Vec::new()
            },
            token_folded_chars: if case_matching == CaseMatching::UnicodeInsensitive && kv_substring
            {
                keys.iter()
                    .flat_map(|key| key.chars())
                    .map(casefold_table::fold_char)
                    .filter(|c| !is_kv_token_break(*c))
                    .collect()
            } else {
                HashSet::new()
            },
            keys,
            groups,
            automaton,
            kv_substring_automaton,
            kv_suffix_trie,
            exact_keys,
            exact_by_spelling,
            flavor,
            mode,
            separator_mask,
            canonical_separator,
            case_matching,
            split_camel_case,
            has_multi_segment_keys,
        })
    }

    /// The number of registered keys (`keys` + `exact_keys`), counting
    /// duplicates and cross-list entries the way `CompiledPatterns.__len__`
    /// counts its patterns.
    pub fn len(&self) -> usize {
        self.keys.len().saturating_add(self.exact_keys.len())
    }

    /// Whether no keys were registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The matched pattern in its original registration spelling, or `None`.
    /// Whole-input `exact_keys` are checked first, in registration order.
    ///
    /// Other candidates rank by earliest start, then longest cover, then a spelling
    /// literally present in the input over one that only matches after
    /// canonicalization, then the longer registered pattern, then the earliest
    /// registration. With both `split_camel_case` and `separator_equivalence`
    /// on, the input may be scanned twice: once as written (with separators
    /// canonicalized) and once with a virtual canonical separator at every
    /// camelCase boundary, so neither spelling can hide the other. A
    /// [`KeyCaseFold::Unicode`] matcher folds case with Unicode 17.0.0 simple
    /// case folding plus CPython `re.IGNORECASE`'s `U+0130`/`U+0131` to `'i'`
    /// tailoring, while ranking candidates and evaluating camelCase boundaries
    /// in the input's raw byte coordinates.
    pub fn matching_key(&self, key: &str) -> Option<&str> {
        if let Some(index) = self.exact_hit(key) {
            return Some(self.exact_keys[index].as_str());
        }
        self.best_hit(key).map(|hit| self.keys[hit.index].as_str())
    }

    /// The best `keys` candidate, ranked by the documented tie-break.
    fn best_hit(&self, key: &str) -> Option<KeyHit> {
        debug_assert_eq!(
            self.flavor,
            KeyMatcherFlavor::Standalone,
            "whole-key queries require KeyMatcherFlavor::Standalone"
        );
        let raw = key.as_bytes();
        let mut best: Option<KeyHit> = None;
        if self.automaton.is_some() {
            if self.case_matching == CaseMatching::UnicodeInsensitive && !key.is_ascii() {
                best = self.fold_unicode_scan(key);
            } else {
                let camel = self.camel_boundaries(raw);
                match self.canonical_separator {
                    Some(separator) => {
                        let mut scratch = KeyScanScratch::new();
                        for &byte in raw {
                            scratch.push(self.canonicalize(byte));
                        }
                        best = self.scan(key, scratch.as_slice(), &camel, SpanMap::Identity);
                        if camel.active && self.has_multi_segment_keys {
                            let insertions =
                                self.camel_canonical(raw, &camel, separator, &mut scratch);
                            best = better(
                                best,
                                self.scan(
                                    key,
                                    scratch.as_slice(),
                                    &CamelBoundaries::inactive(),
                                    SpanMap::Inserted(&insertions),
                                ),
                            );
                        }
                    }
                    None => best = self.scan(key, raw, &camel, SpanMap::Identity),
                }
            }
        }
        best
    }

    /// The registered key that ends exactly at `end`, longest first, offered
    /// to `accept` until one is taken: the delimiter-shaped question a `kv`
    /// rule asks, answered with this matcher's canonicalization, case
    /// folding, camelCase boundaries, and separator equivalence.
    ///
    /// `floor` bounds the lookup's left edge, so a candidate never reaches
    /// back into text the caller already exempted or spent. `accept` sees each
    /// candidate's raw start and whether an ASCII camelCase boundary sits
    /// there (which is how a `kv` key token ends at a virtual separator).
    /// `scratch` is the caller's per-scan buffer, so a delimiter loop pays no
    /// per-delimiter allocation.
    pub(crate) fn suffix_key(
        &self,
        text: &str,
        end: usize,
        floor: usize,
        scratch: &mut KeyScanScratch,
        accept: &mut impl FnMut(KvSuffixHit) -> bool,
    ) -> Option<usize> {
        let raw = text.as_bytes();
        if self.groups.is_empty() || end > raw.len() || end <= floor {
            return None;
        }
        let trie = self.kv_suffix_trie.as_ref()?;
        scratch.starts.clear();
        if !self.collect_suffix_starts(trie, text, floor, end, None, scratch) {
            return None;
        }
        if self.split_camel_case && self.has_multi_segment_keys {
            self.collect_suffix_starts(
                trie,
                text,
                floor,
                end,
                Some(KEY_MATCHER_SEPARATOR_SENTINEL),
                scratch,
            );
            scratch.starts.sort_unstable();
            scratch.starts.dedup();
        } else {
            // Pass 1 walks strictly decreasing raw starts without duplicates,
            // so reversing yields ascending starts (longest suffix first) in O(K).
            scratch.starts.reverse();
            debug_assert!(scratch.starts.windows(2).all(|pair| pair[0] < pair[1]));
        }
        for &start_of_key in &scratch.starts {
            let hit = KvSuffixHit {
                start: start_of_key,
                camel_boundary: self.split_camel_case
                    && camel_boundary_at(raw, self.separator_mask, start_of_key),
            };
            if accept(hit) {
                return Some(start_of_key);
            }
        }
        None
    }

    /// The registered key inside the enclosing key token that ends at `end`,
    /// with the token's own start: `kv`'s `substring` question. The token walk
    /// stops at `floor` and never crosses `=` or `:`, so enclosing tokens are
    /// pairwise disjoint across delimiters (strictly O(n) for the whole scan)
    /// and always land on a UTF-8 char boundary.
    pub(crate) fn substring_key(
        &self,
        text: &str,
        end: usize,
        floor: usize,
        scratch: &mut KeyScanScratch,
    ) -> Option<(usize, usize)> {
        let token_start = self.key_token_start(text, end, floor);
        if token_start >= end {
            return None;
        }
        let token = &text[token_start..end];
        let automaton = self.kv_substring_automaton.as_ref()?;
        let start = if self.case_matching == CaseMatching::UnicodeInsensitive && !token.is_ascii() {
            scratch.clear();
            for (raw_start, c) in token.char_indices() {
                let mut buffer = [0u8; 4];
                let len = self.canonical_scalar(c, &mut buffer);
                scratch.push_slice(&buffer[..len]);
                for _ in 0..len {
                    scratch.push_origin(raw_start);
                }
            }
            let hit = automaton.find(scratch.as_slice())?;
            scratch.origins[hit.start()]
        } else {
            automaton.find(token.as_bytes())?.start()
        };
        Some((token_start + start, token_start))
    }

    fn key_token_start(&self, text: &str, end: usize, floor: usize) -> usize {
        let bytes = text.as_bytes();
        if self.token_extra_chars.is_empty() && self.token_folded_chars.is_empty() {
            let mut start = end;
            while start > floor && is_key_continue(bytes[start - 1]) {
                start -= 1;
            }
            return start;
        }
        let mut start = end;
        for (offset, c) in text[floor..end].char_indices().rev() {
            let part_of_token = (c.is_ascii() && is_key_continue(c as u8))
                || self.token_extra_chars.contains(&c)
                || self
                    .token_folded_chars
                    .contains(&casefold_table::fold_char(c));
            if !part_of_token {
                break;
            }
            start = floor + offset;
        }
        start
    }

    /// Walk `text[floor..end]` backwards through `trie`, canonicalizing one
    /// scalar at a time and appending the raw start of every registered key
    /// ending at `end`. Returns `false` if the final scalar before `end`
    /// cannot match any pattern ending (so neither pass can match).
    fn collect_suffix_starts(
        &self,
        trie: &SuffixTrie,
        text: &str,
        floor: usize,
        end: usize,
        virtual_separator: Option<u8>,
        scratch: &mut KeyScanScratch,
    ) -> bool {
        let raw = text.as_bytes();
        let mut node = 0u32;
        let mut first_scalar = true;
        for (offset, c) in text[floor..end].char_indices().rev() {
            let origin = floor + offset;
            let mut buffer = [0u8; 4];
            let len = self.canonical_scalar(c, &mut buffer);
            for &byte in buffer[..len].iter().rev() {
                let Some(next) = trie.step(node, byte) else {
                    return !first_scalar;
                };
                node = next;
            }
            first_scalar = false;
            if trie.is_terminal(node) {
                scratch.starts.push(origin);
            }
            if let Some(separator) = virtual_separator
                && camel_boundary_at(raw, self.separator_mask, origin)
            {
                let Some(next) = trie.step(node, separator) else {
                    break;
                };
                node = next;
                if trie.is_terminal(node) {
                    scratch.starts.push(origin);
                }
            }
        }
        true
    }

    /// The canonical bytes of one raw scalar: folded by the configured
    /// alphabet, then separator-canonicalized, never split.
    fn canonical_scalar(&self, c: char, out: &mut [u8; 4]) -> usize {
        let folded = match self.case_matching {
            CaseMatching::Sensitive => c,
            CaseMatching::AsciiInsensitive => c.to_ascii_lowercase(),
            CaseMatching::UnicodeInsensitive => casefold_table::fold_char(c),
        };
        let len = folded.encode_utf8(out).len();
        for byte in &mut out[..len] {
            *byte = self.canonicalize(*byte);
        }
        len
    }

    /// Scan a non-ASCII key under Unicode folding: fold the whole haystack
    /// first (recording each folded byte's raw origin), then run the same two
    /// passes an ASCII input runs — as written, and (when it can win) with a
    /// virtual canonical separator at every raw camelCase boundary.
    fn fold_unicode_scan(&self, key: &str) -> Option<KeyHit> {
        let camel = self.camel_boundaries(key.as_bytes());
        let mut scratch = KeyScanScratch::new();
        let mut boundary_to_raw = Vec::with_capacity(key.len() + 1);
        for (raw_start, c) in key.char_indices() {
            self.push_folded(&mut scratch, &mut boundary_to_raw, raw_start, c);
        }
        boundary_to_raw.push(key.len());
        let mut best = self.scan(
            key,
            scratch.as_slice(),
            &camel,
            SpanMap::Mapped(&boundary_to_raw),
        );
        if let Some(separator) = self.canonical_separator
            && camel.active
            && self.has_multi_segment_keys
        {
            scratch.clear();
            boundary_to_raw.clear();
            for (raw_start, c) in key.char_indices() {
                if camel.holds(raw_start) {
                    scratch.push(separator);
                    boundary_to_raw.push(raw_start);
                }
                self.push_folded(&mut scratch, &mut boundary_to_raw, raw_start, c);
            }
            boundary_to_raw.push(key.len());
            best = better(
                best,
                self.scan(
                    key,
                    scratch.as_slice(),
                    &CamelBoundaries::inactive(),
                    SpanMap::Mapped(&boundary_to_raw),
                ),
            );
        }
        best
    }

    /// Append `c`'s folded and canonicalized bytes to `scratch`, recording the
    /// raw byte offset of the scalar behind each emitted byte, so a folded
    /// span maps back to the raw UTF-8 span it covers even when a fold grows
    /// or shrinks the byte length.
    fn push_folded(
        &self,
        scratch: &mut KeyScanScratch,
        boundary_to_raw: &mut Vec<usize>,
        raw_start: usize,
        c: char,
    ) {
        let mut buffer = [0u8; 4];
        let len = self.canonical_scalar(c, &mut buffer);
        for &byte in &buffer[..len] {
            scratch.push(byte);
            boundary_to_raw.push(raw_start);
        }
    }

    /// Fill `scratch` with the input canonicalized and a virtual canonical
    /// separator inserted at every camelCase boundary, and report the canonical
    /// positions those insertions occupy.
    fn camel_canonical(
        &self,
        raw: &[u8],
        camel: &CamelBoundaries<'_>,
        separator: u8,
        scratch: &mut KeyScanScratch,
    ) -> Vec<usize> {
        scratch.clear();
        let mut insertions = Vec::new();
        for (boundary, &byte) in raw.iter().enumerate() {
            if camel.holds(boundary) {
                insertions.push(scratch.len());
                scratch.push(separator);
            }
            scratch.push(self.canonicalize(byte));
        }
        insertions
    }

    /// Is `key` sensitive? Exactly `matching_key(key).is_some()`.
    pub fn is_sensitive(&self, key: &str) -> bool {
        self.matching_key(key).is_some()
    }

    /// The earliest `exact_keys` entry equal to the whole input, which is the
    /// only exact-literal candidate on a fixed input.
    fn exact_hit(&self, key: &str) -> Option<usize> {
        let position = self.exact_by_spelling.partition_point(|&index| {
            compare_spellings(&self.exact_keys[index], key, self.case_matching) == Ordering::Less
        });
        let &index = self.exact_by_spelling.get(position)?;
        (compare_spellings(&self.exact_keys[index], key, self.case_matching) == Ordering::Equal)
            .then_some(index)
    }

    /// The best candidate found in `text`, which runs in canonicalized
    /// coordinates that `map` brings back to the input's own bytes; `key` is
    /// the input itself, which a candidate's spelling is checked against.
    fn scan(
        &self,
        key: &str,
        text: &[u8],
        camel: &CamelBoundaries<'_>,
        map: SpanMap<'_>,
    ) -> Option<KeyHit> {
        let automaton = self.automaton.as_ref()?;
        let mut best: Option<KeyHit> = None;
        for hit in automaton.find_overlapping_iter(text) {
            let (from, to) = (hit.start(), hit.end());
            let raw_start = map.raw(from);
            let raw_end = map.raw(to);
            if !self.holds(text, from, to, raw_start, raw_end, camel) {
                continue;
            }
            let (index, exact_literal) =
                self.resolve(hit.pattern().as_usize(), &key[raw_start..raw_end]);
            best = better(
                best,
                Some(KeyHit {
                    start: raw_start,
                    len: raw_end - raw_start,
                    exact_literal,
                    pattern_len: self.keys[index].len(),
                    index,
                }),
            );
        }
        best
    }

    /// The registration a canonical pattern reports on one covered input span:
    /// the member whose own spelling is literally present (compared under the
    /// matcher's case folding), else the earliest registration.
    fn resolve(&self, pattern: usize, covered: &str) -> (usize, bool) {
        let group = &self.groups[pattern];
        let position = group.by_spelling.partition_point(|&index| {
            compare_spellings(&self.keys[index], covered, self.case_matching) == Ordering::Less
        });
        if let Some(&index) = group.by_spelling.get(position)
            && compare_spellings(&self.keys[index], covered, self.case_matching) == Ordering::Equal
        {
            return (index, true);
        }
        (group.first, false)
    }

    /// The camelCase boundaries of this input: none at all unless the matcher
    /// splits camelCase and the input carries an ASCII uppercase byte.
    fn camel_boundaries<'a>(&self, raw: &'a [u8]) -> CamelBoundaries<'a> {
        CamelBoundaries {
            raw,
            separator_mask: self.separator_mask,
            active: self.split_camel_case && raw.iter().any(u8::is_ascii_uppercase),
        }
    }

    /// The byte a canonicalized haystack carries for `byte`.
    #[inline]
    fn canonicalize(&self, byte: u8) -> u8 {
        match self.canonical_separator {
            Some(separator) if self.is_separator(byte) => separator,
            _ => byte,
        }
    }

    /// Is `byte` one of this matcher's separators (the sentinel included)?
    /// The `kv` scan reads its delimiter boundary through this when the
    /// separator alphabet is folded (`case_fold="unicode"` or
    /// `separator_equivalence`), where an ASCII letter stands for its other
    /// cases.
    #[inline]
    pub(crate) fn is_separator(&self, byte: u8) -> bool {
        byte == KEY_MATCHER_SEPARATOR_SENTINEL || is_separator_byte(self.separator_mask, byte)
    }

    /// Does a candidate match sit on the separators the mode requires? The
    /// separator bytes are checked in canonical/folded coordinates while the
    /// virtual camelCase boundaries are checked in the input's raw
    /// coordinates, which a fold that changes UTF-8 length keeps distinct.
    fn holds(
        &self,
        text: &[u8],
        from: usize,
        to: usize,
        raw_start: usize,
        raw_end: usize,
        camel: &CamelBoundaries<'_>,
    ) -> bool {
        match self.mode {
            KeyMode::Substring => true,
            KeyMode::Exact => from == 0 && to == text.len(),
            KeyMode::Segment => {
                let left = from == 0 || self.is_separator(text[from - 1]) || camel.holds(raw_start);
                let right = to == text.len() || self.is_separator(text[to]) || camel.holds(raw_end);
                left && right
            }
        }
    }
}

/// A compiled key matcher plus the input cap and overflow policy its queries
/// enforce.
///
/// The cap is measured in Unicode scalar values by the same shared predicate
/// every redaction entry point uses, so an oversized query is answered before
/// the automaton walks it, and a binding can answer it before borrowing the
/// text at all. Wrap a matcher once and query through this handle;
/// [`CompiledKeyMatcher`] itself stays cap-free so an existing caller's
/// behaviour is unchanged.
pub struct LimitedKeyMatcher {
    matcher: CompiledKeyMatcher,
    max_input_chars: Option<usize>,
    policy: KeyMatcherLimitPolicy,
}

impl LimitedKeyMatcher {
    /// Wrap `matcher` with an input cap (`None` for unbounded) and the policy a
    /// query past it follows.
    pub fn new(
        matcher: CompiledKeyMatcher,
        max_input_chars: Option<usize>,
        policy: KeyMatcherLimitPolicy,
    ) -> Self {
        Self {
            matcher,
            max_input_chars,
            policy,
        }
    }

    /// The cap-free compiled matcher this handle wraps; queries through it are not capped.
    pub fn inner(&self) -> &CompiledKeyMatcher {
        &self.matcher
    }

    /// The most Unicode scalar values one query accepts, or `None` for no cap.
    pub fn max_input_chars(&self) -> Option<usize> {
        self.max_input_chars
    }

    /// What a query past the cap answers.
    pub fn limit_policy(&self) -> KeyMatcherLimitPolicy {
        self.policy
    }

    /// The number of registered keys, exactly [`CompiledKeyMatcher::len`].
    pub fn len(&self) -> usize {
        self.matcher.len()
    }

    /// Whether no keys were registered.
    pub fn is_empty(&self) -> bool {
        self.matcher.is_empty()
    }

    /// Is `key` sensitive?
    ///
    /// Past the cap this refuses under [`KeyMatcherLimitPolicy::Throw`] and
    /// answers `true` (fail closed) under [`KeyMatcherLimitPolicy::Match`],
    /// without scanning the key either way.
    pub fn is_sensitive(&self, key: &str) -> Result<bool> {
        if let Some(max) = self.over_cap(key) {
            return self.policy.overflow_is_sensitive(max);
        }
        Ok(self.matcher.is_sensitive(key))
    }

    /// The matched pattern in its original registration spelling, or `None`.
    ///
    /// Past the cap this always refuses, whatever the policy: a key name can
    /// never be fabricated from a text that was not scanned.
    pub fn matching_key(&self, key: &str) -> Result<Option<&str>> {
        limit_impl::refuse_input_over_limit(key, self.max_input_chars)?;
        Ok(self.matcher.matching_key(key))
    }

    /// The cap `key` exceeds, or `None` when it fits (or no cap applies).
    fn over_cap(&self, key: &str) -> Option<usize> {
        let max = self.max_input_chars?;
        limit_impl::over_input_chars(key, max).then_some(max)
    }
}

/// The registrations behind one canonical automaton pattern.
struct KeyGroup {
    /// Registrations ordered by literal spelling under the configured case
    /// folding, then registration index, for allocation-free lookup.
    by_spelling: Vec<usize>,
    /// The earliest registration, used when no literal spelling is present.
    first: usize,
}

/// Compare registered spellings in the same fold order used by
/// literal-spelling resolution, without allocating a folded query copy.
fn compare_spellings(left: &str, right: &str, case_matching: CaseMatching) -> Ordering {
    match case_matching {
        CaseMatching::Sensitive => left.as_bytes().cmp(right.as_bytes()),
        CaseMatching::AsciiInsensitive => left
            .bytes()
            .map(|byte| byte.to_ascii_lowercase())
            .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase())),
        // UTF-8 byte order equals Unicode scalar order, so comparing folded
        // scalars is a total order consistent with the byte ordering. An ASCII
        // pair is folded and compared as bytes: folding an ASCII scalar is its
        // ASCII lowercase, and both sides being ASCII makes that the identical
        // order without decoding a single scalar. Metadata keys are ASCII far
        // more often than not, and this comparison runs per candidate hit.
        CaseMatching::UnicodeInsensitive => {
            if left.is_ascii() && right.is_ascii() {
                return left
                    .bytes()
                    .map(|byte| byte.to_ascii_lowercase())
                    .cmp(right.bytes().map(|byte| byte.to_ascii_lowercase()));
            }
            left.chars()
                .map(casefold_table::fold_char)
                .cmp(right.chars().map(casefold_table::fold_char))
        }
    }
}

/// One candidate match, in the input's own byte coordinates.
struct KeyHit {
    start: usize,
    len: usize,
    /// Does the registered spelling appear literally in the covered input
    /// (compared under the matcher's case folding)? A hit that only matches
    /// after canonicalization ranks after one that does not.
    exact_literal: bool,
    /// The registered pattern's byte length (the caller-visible spelling's).
    pattern_len: usize,
    /// The registration index within `keys`.
    index: usize,
}

impl KeyHit {
    /// The documented tie-break, lowest first: earliest start, longest cover,
    /// exact literal before canonicalized match, longer pattern, earliest
    /// registration.
    fn rank(
        &self,
    ) -> (
        usize,
        std::cmp::Reverse<usize>,
        bool,
        std::cmp::Reverse<usize>,
        usize,
    ) {
        (
            self.start,
            std::cmp::Reverse(self.len),
            !self.exact_literal,
            std::cmp::Reverse(self.pattern_len),
            self.index,
        )
    }

    fn outranks(&self, other: &Self) -> bool {
        self.rank() < other.rank()
    }
}

/// The better-ranked of two candidates; the incumbent wins ties, so pass order
/// only decides between matches the documented tie-break calls equal.
fn better(current: Option<KeyHit>, candidate: Option<KeyHit>) -> Option<KeyHit> {
    match candidate {
        Some(candidate) if current.as_ref().is_none_or(|best| candidate.outranks(best)) => {
            Some(candidate)
        }
        _ => current,
    }
}

/// Is `byte` one of the configured ASCII separators?
#[inline]
fn is_separator_byte(separator_mask: u128, byte: u8) -> bool {
    byte < 128 && (separator_mask & (1u128 << byte)) != 0
}

/// The key-continuation class a `kv` key token is made of: a key char or a
/// separator that is also a word-ish connector.
pub(crate) fn is_key_continue(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.')
}

/// The characters registered keys carry outside [`is_key_continue`], which a
/// `substring` key token therefore has to keep: everything but the `kv`
/// delimiters, whitespace, quotes, and backslash, so an ordinary ASCII rule
/// keeps exactly the token boundaries it always had.
fn token_extra_chars(keys: &[String]) -> Vec<char> {
    let mut extra_chars = Vec::new();
    for c in keys.iter().flat_map(|key| key.chars()) {
        if !(c.is_ascii() && is_key_continue(c as u8))
            && !is_kv_token_break(c)
            && !extra_chars.contains(&c)
        {
            extra_chars.push(c);
        }
    }
    extra_chars
}

/// Framing that neither a raw nor a fold-equivalent registered character may
/// carry into a `kv` key token.
fn is_kv_token_break(c: char) -> bool {
    c.is_ascii_whitespace() || matches!(c, '=' | ':' | '"' | '\'' | '\\')
}

/// Is there an ASCII camelCase boundary between `boundary - 1` and
/// `boundary`? Read on the input's own bytes (`L -> U`, `D -> U`, `U -> UL`,
/// none across a separator), in the raw coordinates a fold never shifts.
fn camel_boundary_at(raw: &[u8], separator_mask: u128, boundary: usize) -> bool {
    if boundary == 0 || boundary >= raw.len() {
        return false;
    }
    let previous = raw[boundary - 1];
    let current = raw[boundary];
    if is_separator_byte(separator_mask, previous)
        || is_separator_byte(separator_mask, current)
        || !current.is_ascii_uppercase()
    {
        return false;
    }
    previous.is_ascii_lowercase()
        || previous.is_ascii_digit()
        || (previous.is_ascii_uppercase()
            && raw.get(boundary + 1).is_some_and(|next| {
                next.is_ascii_lowercase() && !is_separator_byte(separator_mask, *next)
            }))
}

/// The zero-width ASCII camelCase boundaries of one input, evaluated on its
/// original bytes (`L -> U`, `D -> U`, `U -> UL`, none across a separator).
struct CamelBoundaries<'a> {
    raw: &'a [u8],
    separator_mask: u128,
    /// False for an all-lowercase input, whose every boundary query is then a
    /// single branch, and for haystacks whose boundaries are already
    /// materialized as separators.
    active: bool,
}

impl<'a> CamelBoundaries<'a> {
    fn inactive() -> Self {
        Self {
            raw: &[],
            separator_mask: 0,
            active: false,
        }
    }

    /// Does a virtual boundary sit between `boundary - 1` and `boundary`?
    fn holds(&self, boundary: usize) -> bool {
        self.active && camel_boundary_at(self.raw, self.separator_mask, boundary)
    }
}

/// Maps a span in a canonicalized haystack back to the input's own byte
/// coordinates. Canonicalization is 1:1 for an ASCII input, shifts by the
/// virtual separators the camelCase pass inserts, and is byte-length-changing
/// under Unicode folding; the variants name those three shapes.
enum SpanMap<'a> {
    /// Canonical coordinates are the input's own.
    Identity,
    /// Ascending canonical positions of the inserted virtual separators.
    Inserted(&'a [usize]),
    /// Byte-indexed map from canonical/folded byte offset to raw UTF-8 byte
    /// offset: `boundary_to_raw[canonical]` for every canonical offset, plus a
    /// final entry equal to the input's byte length.
    Mapped(&'a [usize]),
}

impl SpanMap<'_> {
    #[inline]
    fn raw(&self, canonical: usize) -> usize {
        match *self {
            Self::Identity => canonical,
            Self::Inserted(insertions) => {
                canonical - insertions.partition_point(|&position| position < canonical)
            }
            Self::Mapped(boundary_to_raw) => boundary_to_raw[canonical],
        }
    }
}

/// The longest input key whose canonicalized buffers stay on the stack: the
/// camelCase pass adds at most one virtual separator per input byte.
const KEY_MATCHER_STACK_BYTES: usize = 128;

/// [`CompiledKeyMatcher::matching_key`]'s and
/// [`CompiledKeyMatcher::substring_key`]'s canonicalized byte buffer, plus
/// [`CompiledKeyMatcher::suffix_key`]'s reusable candidate list: a
/// metadata-key-sized canonicalized haystack stays on the stack, and a buffer
/// that outgrows the window spills to the heap in place. (`std` has no
/// stack-backed byte buffer, and the redaction graph carries no
/// `smallvec`-style crate to lend one.)
///
/// The window holds the ASCII fast path's worst case - every input byte one
/// canonicalized byte plus one virtual camelCase separator - so a key no
/// longer than [`KEY_MATCHER_STACK_BYTES`] never allocates. A Unicode fold can
/// change the byte length and a longer key can outgrow the window, so the
/// spill is the one growth path: it copies the live prefix and lets the heap
/// double from there.
///
/// A `kv` rule reuses one of these for its whole delimiter loop, which is what
/// keeps resolving a key free of per-delimiter allocation: `origins` holds the
/// raw offset behind each canonical byte for `substring_key`, and `starts`
/// holds the candidate raw starts one `suffix_key` query found.
pub(crate) struct KeyScanScratch {
    /// The stack window.
    stack: [u8; 2 * KEY_MATCHER_STACK_BYTES],
    /// How many of `stack` are live; unused once `heap` is in play.
    len: usize,
    /// The storage for a buffer that outgrew the stack window.
    heap: Option<Vec<u8>>,
    /// The raw byte offset behind each live canonical byte.
    origins: Vec<usize>,
    /// The raw starts one suffix query found, across its passes.
    starts: Vec<usize>,
}

impl KeyScanScratch {
    pub(crate) fn new() -> Self {
        Self {
            stack: [0; 2 * KEY_MATCHER_STACK_BYTES],
            len: 0,
            heap: None,
            origins: Vec::new(),
            starts: Vec::new(),
        }
    }

    fn clear(&mut self) {
        match self.heap.as_mut() {
            Some(heap) => heap.clear(),
            None => self.len = 0,
        }
        self.origins.clear();
    }

    fn len(&self) -> usize {
        match &self.heap {
            Some(heap) => heap.len(),
            None => self.len,
        }
    }

    /// Move the live stack bytes into a heap buffer with room for `additional`
    /// more, and return it.
    fn spill(&mut self, additional: usize) -> &mut Vec<u8> {
        let Self {
            stack, len, heap, ..
        } = self;
        heap.get_or_insert_with(|| {
            let capacity = len.saturating_add(additional).max(stack.len() * 2);
            let mut spilled = Vec::with_capacity(capacity);
            spilled.extend_from_slice(&stack[..*len]);
            spilled
        })
    }

    fn push(&mut self, byte: u8) {
        if let Some(heap) = self.heap.as_mut() {
            heap.push(byte);
        } else if self.len < self.stack.len() {
            self.stack[self.len] = byte;
            self.len += 1;
        } else {
            self.spill(1).push(byte);
        }
    }

    fn push_slice(&mut self, bytes: &[u8]) {
        if let Some(heap) = self.heap.as_mut() {
            heap.extend_from_slice(bytes);
        } else if self.len + bytes.len() <= self.stack.len() {
            self.stack[self.len..self.len + bytes.len()].copy_from_slice(bytes);
            self.len += bytes.len();
        } else {
            self.spill(bytes.len()).extend_from_slice(bytes);
        }
    }

    fn push_origin(&mut self, origin: usize) {
        self.origins.push(origin);
    }

    fn as_slice(&self) -> &[u8] {
        match &self.heap {
            Some(heap) => heap,
            None => &self.stack[..self.len],
        }
    }
}

/// One node in [`SuffixTrie`], storing a contiguous slice of sorted outgoing
/// byte edges in the trie's flat CSR arrays.
struct SuffixNode {
    edge_start: u32,
    edge_len: u16,
    terminal: bool,
}

/// Flat CSR reversed byte trie over canonicalized `kv` key patterns.
///
/// Patterns are inserted from last byte to first, so a single backward walk
/// from a delimiter finds every registered key ending there in O(K) steps with
/// zero per-node heap allocations.
struct SuffixTrie {
    nodes: Vec<SuffixNode>,
    edge_bytes: Vec<u8>,
    edge_targets: Vec<u32>,
}

impl SuffixTrie {
    fn build(patterns: &[Vec<u8>]) -> Result<Self> {
        const NONE: u32 = u32::MAX;

        fn checked_u32(value: usize) -> Result<u32> {
            u32::try_from(value)
                .ok()
                .filter(|&v| v < NONE)
                .ok_or_else(|| RedactorError::new("key suffix trie exceeds index capacity"))
        }

        let mut head: Vec<u32> = vec![NONE];
        let mut terminal: Vec<bool> = vec![false];
        let mut edge_count: Vec<u16> = vec![0];
        let mut link_byte: Vec<u8> = Vec::new();
        let mut link_target: Vec<u32> = Vec::new();
        let mut link_next: Vec<u32> = Vec::new();

        for pattern in patterns {
            let mut node = 0usize;
            for &byte in pattern.iter().rev() {
                let mut cur = head[node];
                let mut found = None;
                while cur != NONE {
                    let idx = cur as usize;
                    if link_byte[idx] == byte {
                        found = Some(link_target[idx] as usize);
                        break;
                    }
                    cur = link_next[idx];
                }
                node = match found {
                    Some(next) => next,
                    None => {
                        let next_node = checked_u32(head.len())?;
                        let edge_id = checked_u32(link_byte.len())?;
                        head.push(NONE);
                        terminal.push(false);
                        edge_count.push(0);
                        link_byte.push(byte);
                        link_target.push(next_node);
                        link_next.push(head[node]);
                        head[node] = edge_id;
                        edge_count[node] += 1;
                        next_node as usize
                    }
                };
            }
            terminal[node] = true;
        }

        let node_count = head.len();
        let total_edges = link_byte.len();
        let mut nodes = Vec::with_capacity(node_count);
        let mut edge_bytes = Vec::with_capacity(total_edges);
        let mut edge_targets = Vec::with_capacity(total_edges);
        let mut scratch_edges: Vec<(u8, u32)> = Vec::new();

        for node in 0..node_count {
            let edge_start = checked_u32(edge_bytes.len())?;
            let edge_len = edge_count[node];
            scratch_edges.clear();
            let mut cur = head[node];
            while cur != NONE {
                let idx = cur as usize;
                scratch_edges.push((link_byte[idx], link_target[idx]));
                cur = link_next[idx];
            }
            debug_assert_eq!(scratch_edges.len(), usize::from(edge_len));
            scratch_edges.sort_unstable_by_key(|&(byte, _)| byte);
            for &(byte, target) in &scratch_edges {
                edge_bytes.push(byte);
                edge_targets.push(target);
            }
            nodes.push(SuffixNode {
                edge_start,
                edge_len,
                terminal: terminal[node],
            });
        }

        Ok(Self {
            nodes,
            edge_bytes,
            edge_targets,
        })
    }

    #[inline]
    fn step(&self, node: u32, byte: u8) -> Option<u32> {
        let entry = &self.nodes[node as usize];
        let start = entry.edge_start as usize;
        let end = start + usize::from(entry.edge_len);
        let idx = self.edge_bytes[start..end].binary_search(&byte).ok()?;
        Some(self.edge_targets[start + idx])
    }

    #[inline]
    fn is_terminal(&self, node: u32) -> bool {
        self.nodes[node as usize].terminal
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::redactor_error::RedactorErrorKind;

    fn matcher_with(
        keys: &[&str],
        exact: &[&str],
        options: KeyMatcherOptions,
    ) -> CompiledKeyMatcher {
        CompiledKeyMatcher::compile_with_options(
            keys.iter().map(|k| (*k).to_owned()).collect(),
            exact.iter().map(|k| (*k).to_owned()).collect(),
            options,
        )
        .expect("compiles")
    }

    fn segment_options(separators: &str) -> KeyMatcherOptions {
        KeyMatcherOptions {
            separators: separators.to_owned(),
            ..KeyMatcherOptions::default()
        }
    }

    fn matcher(
        keys: &[&str],
        exact: &[&str],
        mode: KeyMode,
        separators: &str,
    ) -> CompiledKeyMatcher {
        matcher_with(
            keys,
            exact,
            KeyMatcherOptions {
                mode,
                ..segment_options(separators)
            },
        )
    }

    fn camel_matcher(keys: &[&str]) -> CompiledKeyMatcher {
        matcher_with(
            keys,
            &[],
            KeyMatcherOptions {
                split_camel_case: true,
                ..segment_options("._-")
            },
        )
    }

    fn equivalence_matcher(keys: &[&str], separators: &str) -> CompiledKeyMatcher {
        matcher_with(
            keys,
            &[],
            KeyMatcherOptions {
                separator_equivalence: true,
                ..segment_options(separators)
            },
        )
    }

    #[test]
    fn key_matcher_matches_the_wfa_contract() {
        let keys = [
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
        let compiled = matcher(&keys, &[], KeyMode::Segment, "._-");
        assert!(compiled.is_sensitive("http.request.header.authorization"));
        assert!(compiled.is_sensitive("gen_ai.session.id"));
        assert!(compiled.is_sensitive("user.email"));
        assert!(!compiled.is_sensitive("tokenizer.version"));
        assert_eq!(compiled.matching_key("tokenizer.token"), Some("token"));
        assert_eq!(
            compiled.matching_key("http.request.header.authorization"),
            Some("authorization")
        );
        assert_eq!(compiled.matching_key("x.api-key.v1"), Some("api-key"));
        assert_eq!(compiled.matching_key("a.api_key"), Some("api_key"));
        assert_eq!(compiled.matching_key("nope"), None);
    }

    #[test]
    fn key_matcher_compile_keeps_the_new_segmentations_disabled() {
        let equivalent = matcher(&["api_key"], &[], KeyMode::Segment, "._-");
        assert_eq!(equivalent.matching_key("x-api-key"), None);

        let camel = matcher(&["api"], &[], KeyMode::Segment, "._-");
        assert_eq!(camel.matching_key("userApiKey"), None);
    }

    #[test]
    fn key_matcher_exact_keys_win_and_tie_breaking_is_deterministic() {
        let compiled = matcher(&["token"], &["authorization"], KeyMode::Substring, "");
        assert_eq!(
            compiled.matching_key("authorization"),
            Some("authorization")
        );
        let later_exact = matcher(&["token"], &["other", "TOKEN"], KeyMode::Substring, "");
        assert_eq!(later_exact.matching_key("token"), Some("TOKEN"));
        let duplicate_exact = matcher(
            &["token"],
            &["other", "TOKEN", "token"],
            KeyMode::Substring,
            "",
        );
        assert_eq!(duplicate_exact.matching_key("token"), Some("TOKEN"));
        assert_eq!(duplicate_exact.matching_key("TOKEN"), Some("TOKEN"));
        assert_eq!(duplicate_exact.matching_key("other"), Some("other"));
        let sensitive_exact = matcher_with(
            &[],
            &["TOKEN", "token"],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separators: String::new(),
                case_insensitive: false,
                ..KeyMatcherOptions::default()
            },
        );
        assert_eq!(sensitive_exact.matching_key("TOKEN"), Some("TOKEN"));
        assert_eq!(sensitive_exact.matching_key("token"), Some("token"));
        assert_eq!(sensitive_exact.matching_key("Token"), None);
        // earliest start wins, then the longest pattern, then the earliest index
        let compiled = matcher(&["key", "api_key"], &[], KeyMode::Substring, "");
        assert_eq!(compiled.matching_key("api_key"), Some("api_key"));
        let compiled = matcher(&["abc", "abcd"], &[], KeyMode::Substring, "");
        assert_eq!(compiled.matching_key("zabcd"), Some("abcd"));
    }

    #[test]
    fn key_matcher_validates_its_arguments() {
        assert!(
            CompiledKeyMatcher::compile(vec![], vec![], KeyMode::Segment, ".".into(), true)
                .is_err()
        );
        assert!(
            CompiledKeyMatcher::compile(
                vec![String::new()],
                vec![],
                KeyMode::Exact,
                String::new(),
                true
            )
            .is_err()
        );
        assert!(
            CompiledKeyMatcher::compile(
                vec!["a".to_owned()],
                vec![],
                KeyMode::Segment,
                String::new(),
                true
            )
            .is_err()
        );
        assert!(
            CompiledKeyMatcher::compile(
                vec!["a".to_owned()],
                vec![],
                KeyMode::Segment,
                "é".to_owned(),
                true
            )
            .is_err()
        );
    }

    #[test]
    fn key_matcher_case_sensitivity_follows_the_flag() {
        let insensitive = matcher(&["Token"], &["AuthHeader"], KeyMode::Exact, "");
        assert_eq!(insensitive.matching_key("TOKEN"), Some("Token"));
        assert_eq!(insensitive.matching_key("token"), Some("Token"));
        assert_eq!(insensitive.matching_key("authheader"), Some("AuthHeader"));
        assert_eq!(insensitive.matching_key("AUTHHEADER"), Some("AuthHeader"));
        let sensitive = CompiledKeyMatcher::compile(
            vec!["token".to_owned()],
            vec![],
            KeyMode::Exact,
            String::new(),
            false,
        )
        .expect("compiles");
        assert!(sensitive.is_sensitive("token"));
        assert!(!sensitive.is_sensitive("TOKEN"));

        // ASCII letters in `separators` follow `case_insensitive` uniformly
        // across boundary checks and separator equivalence.
        for separators in ["z", "Z"] {
            for separator_equivalence in [false, true] {
                let folded = matcher_with(
                    &["a"],
                    &[],
                    KeyMatcherOptions {
                        separators: separators.to_owned(),
                        case_insensitive: true,
                        separator_equivalence,
                        ..KeyMatcherOptions::default()
                    },
                );
                assert_eq!(
                    folded.matching_key("ZaZ"),
                    Some("a"),
                    "insensitive separators={separators:?} equiv={separator_equivalence}"
                );
                assert_eq!(
                    folded.matching_key("zaz"),
                    Some("a"),
                    "insensitive separators={separators:?} equiv={separator_equivalence}"
                );

                let literal = matcher_with(
                    &["a"],
                    &[],
                    KeyMatcherOptions {
                        separators: separators.to_owned(),
                        case_insensitive: false,
                        separator_equivalence,
                        ..KeyMatcherOptions::default()
                    },
                );
                assert_eq!(
                    literal.matching_key("ZaZ"),
                    (separators == "Z").then_some("a"),
                    "sensitive separators={separators:?} equiv={separator_equivalence}"
                );
                assert_eq!(
                    literal.matching_key("zaz"),
                    (separators == "z").then_some("a"),
                    "sensitive separators={separators:?} equiv={separator_equivalence}"
                );
            }
        }

        for case_insensitive in [true, false] {
            for separator_equivalence in [false, true] {
                let mixed = matcher_with(
                    &["api_key"],
                    &[],
                    KeyMatcherOptions {
                        separators: "z_-".to_owned(),
                        case_insensitive,
                        separator_equivalence,
                        ..KeyMatcherOptions::default()
                    },
                );
                assert_eq!(
                    mixed.matching_key("apiZkey"),
                    (case_insensitive && separator_equivalence).then_some("api_key"),
                    "mixed ci={case_insensitive} equiv={separator_equivalence}"
                );
                assert_eq!(
                    mixed.matching_key("apizkey"),
                    separator_equivalence.then_some("api_key"),
                    "mixed lowercase sep ci={case_insensitive} equiv={separator_equivalence}"
                );
                assert_eq!(
                    mixed.matching_key("Zapi_keyZ"),
                    case_insensitive.then_some("api_key"),
                    "mixed upper boundary ci={case_insensitive} equiv={separator_equivalence}"
                );
                assert_eq!(
                    mixed.matching_key("zapi_keyz"),
                    Some("api_key"),
                    "mixed lower boundary ci={case_insensitive} equiv={separator_equivalence}"
                );
            }
        }
    }

    #[test]
    fn key_matcher_enforces_key_count_and_spec_byte_budgets() {
        let too_many: Vec<String> = (0..=crate::redactor_impl::MAX_KEY_MATCHER_KEYS)
            .map(|i| format!("k{i}"))
            .collect();
        let err =
            CompiledKeyMatcher::compile(too_many, vec![], KeyMode::Exact, String::new(), true)
                .err()
                .expect("must refuse excess key count");
        assert_eq!(err.kind(), RedactorErrorKind::Refused);
        assert!(err.message().contains("too many keys"));

        let oversized = vec!["k".repeat(crate::redactor_impl::MAX_KEY_MATCHER_BYTES + 1)];
        let err =
            CompiledKeyMatcher::compile(oversized, vec![], KeyMode::Exact, String::new(), true)
                .err()
                .expect("must refuse oversized key spec");
        assert_eq!(err.kind(), RedactorErrorKind::Refused);
        assert!(err.message().contains("budget"));
    }

    #[test]
    fn key_matcher_camel_splitting_segments_on_lowercase_digit_and_acronym_boundaries() {
        assert_eq!(
            camel_matcher(&["api"]).matching_key("userApiKey"),
            Some("api")
        );
        assert_eq!(
            camel_matcher(&["token"]).matching_key("v2Token"),
            Some("token")
        );
        assert_eq!(
            camel_matcher(&["http"]).matching_key("parseHTTPResponse"),
            Some("http")
        );
        assert_eq!(
            camel_matcher(&["oauth"]).matching_key("userOAuthToken"),
            Some("oauth")
        );
        assert_eq!(
            camel_matcher(&["authorization"]).matching_key("HTTPAuthorization"),
            Some("authorization")
        );
        assert_eq!(
            camel_matcher(&["token"]).matching_key("oauth2Token"),
            Some("token")
        );
    }

    #[test]
    fn key_matcher_camel_splitting_leaves_the_other_transitions_whole() {
        assert_eq!(camel_matcher(&["ab"]).matching_key("ab1cd"), None);
        assert_eq!(camel_matcher(&["ab"]).matching_key("AB1cd"), None);
        assert_eq!(camel_matcher(&["abc"]).matching_key("123abc"), None);
        assert_eq!(camel_matcher(&["user"]).matching_key("userÜser"), None);
    }

    #[test]
    fn key_matcher_camel_splitting_can_be_the_only_segmentation() {
        // No separators at all: the virtual camelCase boundaries are the only
        // ones left, and the matcher still compiles and segments.
        let camel_only = matcher_with(
            &["api"],
            &[],
            KeyMatcherOptions {
                split_camel_case: true,
                ..segment_options("")
            },
        );
        assert_eq!(camel_only.matching_key("userApiKey"), Some("api"));
        assert_eq!(camel_only.matching_key("user_api_key"), None);

        let case_sensitive = matcher_with(
            &["Api"],
            &[],
            KeyMatcherOptions {
                case_insensitive: false,
                split_camel_case: true,
                ..segment_options("._-")
            },
        );
        assert_eq!(case_sensitive.matching_key("userApiKey"), Some("Api"));
        assert_eq!(case_sensitive.matching_key("userapiKey"), None);
    }

    #[test]
    fn key_matcher_camel_splitting_leaves_exact_keys_and_patterns_literal() {
        let options = KeyMatcherOptions {
            split_camel_case: true,
            separator_equivalence: true,
            ..segment_options("._-")
        };
        let exact = matcher_with(&["other"], &["api", "api_key"], options.clone());
        assert_eq!(exact.matching_key("userApiKey"), None);
        assert_eq!(exact.matching_key("x-api-key"), None);
        assert_eq!(exact.matching_key("api"), Some("api"));
        assert_eq!(exact.matching_key("api_key"), Some("api_key"));

        // A registered camelCase pattern is a literal, not a segmentation
        // request: it matches where the input spells it that way.
        let literal = matcher_with(&["apiKey"], &[], options);
        assert_eq!(literal.matching_key("my-apiKey-v1"), Some("apiKey"));
        assert_eq!(literal.matching_key("my-api-key"), None);
    }

    #[test]
    fn key_matcher_separator_equivalence_maps_every_separator_spelling_positionally() {
        let matcher = equivalence_matcher(&["api_key"], "._-");
        for key in [
            "x-api-key",
            "x.api.key",
            "x_api_key",
            "x-api.key",
            "x.api-key",
        ] {
            assert_eq!(matcher.matching_key(key), Some("api_key"), "{key}");
        }
        // The boundaries themselves are unchanged: a separator still has to
        // sit where the pattern expects one.
        assert_eq!(matcher.matching_key("xapi_key"), None);
        assert_eq!(
            equivalence_matcher(&["b_c"], "._-").matching_key("xa.b-c"),
            Some("b_c")
        );
    }

    #[test]
    fn key_matcher_separator_equivalence_never_collapses_empty_segments() {
        let matcher = equivalence_matcher(&["api_key"], "._-");
        assert_eq!(matcher.matching_key("apikey"), None);
        assert_eq!(matcher.matching_key("api__key"), None);

        // A separator-edged or separator-only registration is its own literal
        // spelling, never a degenerate empty pattern.
        assert_eq!(
            equivalence_matcher(&["_api_"], "._-").matching_key("api"),
            None
        );
        assert_eq!(equivalence_matcher(&["."], "._-").matching_key("a.b"), None);
        let pair = equivalence_matcher(&["a_b"], "._-");
        assert_eq!(pair.matching_key("a-b"), Some("a_b"));
        assert_eq!(pair.matching_key("a..b"), None);
    }

    #[test]
    fn key_matcher_separator_equivalence_reports_the_spelling_actually_present() {
        let matcher = equivalence_matcher(&["api_key", "api-key"], "._-");
        assert_eq!(matcher.matching_key("x.api-key.v1"), Some("api-key"));
        assert_eq!(matcher.matching_key("x_api_key.v1"), Some("api_key"));
        // Registration order alone decides nothing while a literal spelling
        // exists: the same registrations reversed answer the same way.
        let reversed = equivalence_matcher(&["api-key", "api_key"], "._-");
        assert_eq!(reversed.matching_key("x_api_key.v1"), Some("api_key"));
        // With no equivalent spelling present, the earliest registration wins.
        let canonical = equivalence_matcher(&["api.key", "api_key"], "._-");
        assert_eq!(canonical.matching_key("x-api-key.v1"), Some("api.key"));

        let exact = matcher_with(
            &["api_key", "api-key"],
            &[],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        assert_eq!(exact.matching_key("api-key"), Some("api-key"));
        assert_eq!(exact.matching_key("api_key"), Some("api_key"));
        assert_eq!(exact.matching_key("api.key"), Some("api_key"));
    }

    #[test]
    fn key_matcher_separator_equivalence_spans_the_whole_input_in_exact_mode() {
        let matcher = matcher_with(
            &["set-cookie", "x-csrf-token", "cookie"],
            &[],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        for key in [
            "set-cookie",
            "set_cookie",
            "set.cookie",
            "x-csrf-token",
            "x_csrf_token",
            "x.csrf.token",
            "cookie",
            "COOKIE",
        ] {
            assert!(matcher.is_sensitive(key), "{key}");
        }
        // `exact` still means the whole input: equivalence changes which
        // bytes count as a separator, never how much of the input a match
        // covers.
        for key in [
            "cookie_banner",
            "cookie_consent",
            "mycookie",
            "x-set-cookie",
        ] {
            assert_eq!(matcher.matching_key(key), None, "{key}");
        }
    }

    #[test]
    fn key_matcher_separator_equivalence_stays_positional_in_exact_mode() {
        let matcher = matcher_with(
            &["api_key"],
            &[],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        assert_eq!(matcher.matching_key("api_key"), Some("api_key"));
        assert_eq!(matcher.matching_key("api-key"), Some("api_key"));
        // A positional 1-to-1 fold never drops or doubles a segment.
        assert_eq!(matcher.matching_key("apikey"), None);
        assert_eq!(matcher.matching_key("api__key"), None);

        // Leading, trailing, repeated, and separator-only registrations keep
        // their exact shape: every position must still hold one separator.
        for (registered, equivalent, missing_separator) in [
            ("_api", "-api", "api"),
            ("api_", "api-", "api"),
            ("a__b", "a.-b", "a_b"),
            (".", "-", ""),
        ] {
            let edged = matcher_with(
                &[registered],
                &[],
                KeyMatcherOptions {
                    mode: KeyMode::Exact,
                    separator_equivalence: true,
                    ..segment_options("._-")
                },
            );
            assert_eq!(edged.matching_key(registered), Some(registered));
            assert_eq!(edged.matching_key(equivalent), Some(registered));
            assert_eq!(edged.matching_key(missing_separator), None);
        }

        // Only the configured separator bytes fold.
        let narrow = matcher_with(
            &["a_b"],
            &[],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separators: "z_".to_owned(),
                separator_equivalence: true,
                ..segment_options("")
            },
        );
        assert_eq!(narrow.matching_key("a_b"), Some("a_b"));
        assert_eq!(narrow.matching_key("a-b"), None);
        assert_eq!(narrow.matching_key("aXb"), None);
    }

    #[test]
    fn key_matcher_exact_mode_equivalence_keeps_exact_keys_literal() {
        // `exact_keys` are whole-input literals whatever the mode, so
        // equivalence never widens them.
        let literal = matcher_with(
            &["other"],
            &["api_key"],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        assert_eq!(literal.matching_key("api_key"), Some("api_key"));
        assert_eq!(literal.matching_key("API_KEY"), Some("api_key"));
        assert_eq!(literal.matching_key("api-key"), None);
    }

    #[test]
    fn key_matcher_exact_mode_equivalence_keeps_case_sensitivity() {
        let sensitive = matcher_with(
            &["api_key"],
            &[],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                case_insensitive: false,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        assert_eq!(sensitive.matching_key("api-key"), Some("api_key"));
        assert_eq!(sensitive.matching_key("API-KEY"), None);
    }

    #[test]
    fn key_matcher_counts_every_registration() {
        // The count is what the caller registered, not what the automaton
        // compiled: canonically identical spellings share one pattern but each
        // is its own registration, and `exact_keys` are registrations too.
        let matcher = matcher_with(
            &["API", "api", "api", "token"],
            &["token", "authorization"],
            segment_options("._-"),
        );
        assert_eq!(matcher.len(), 6);
        assert!(!matcher.is_empty());
        assert_eq!(
            matcher_with(&["only"], &[], segment_options("._-")).len(),
            1
        );
    }

    #[test]
    fn key_matcher_ranks_candidates_by_the_documented_tie_break() {
        let hit =
            |start: usize, len: usize, exact_literal: bool, pattern_len: usize, index: usize| {
                KeyHit {
                    start,
                    len,
                    exact_literal,
                    pattern_len,
                    index,
                }
            };
        // Earliest start, then longest cover, then a spelling literally
        // present, then the longer pattern, then the earliest registration.
        assert!(hit(1, 2, true, 2, 0).outranks(&hit(2, 9, true, 9, 0)));
        assert!(hit(0, 7, true, 7, 0).outranks(&hit(0, 3, true, 3, 0)));
        assert!(hit(0, 3, true, 3, 0).outranks(&hit(0, 3, false, 3, 0)));
        assert!(hit(0, 3, false, 7, 0).outranks(&hit(0, 3, false, 3, 0)));
        assert!(hit(0, 3, false, 3, 0).outranks(&hit(0, 3, false, 3, 1)));
    }

    #[test]
    fn key_matcher_composes_camel_splitting_with_separator_equivalence() {
        let both = || KeyMatcherOptions {
            split_camel_case: true,
            separator_equivalence: true,
            ..segment_options("._-")
        };
        let matcher = matcher_with(&["api_key"], &[], both());
        for key in [
            "x_api_key",
            "x-api-key",
            "x.api.key",
            "xApiKey",
            "apiKey",
            "x-apiKey",
        ] {
            assert_eq!(matcher.matching_key(key), Some("api_key"), "{key}");
        }
        assert_eq!(matcher.matching_key("xapikey"), None);
        assert_eq!(matcher.matching_key("x.api"), None);

        // Single-word patterns keep matching the input as written: the camel
        // pass adds candidates, it never replaces a first-pass match.
        let single = matcher_with(&["apikey", "oauth"], &[], both());
        assert_eq!(single.matching_key("xApiKey"), Some("apikey"));
        assert_eq!(single.matching_key("userOAuth"), Some("oauth"));

        let uppercase_separator = matcher_with(
            &["api_key"],
            &[],
            KeyMatcherOptions {
                separators: "Z_".to_owned(),
                ..both()
            },
        );
        assert_eq!(uppercase_separator.matching_key("xApiKey"), Some("api_key"));

        let literal_letter = matcher_with(
            &["ApizKey", "Other_Key"],
            &[],
            KeyMatcherOptions {
                separators: "Z_".to_owned(),
                case_insensitive: false,
                ..both()
            },
        );
        assert_eq!(literal_letter.matching_key("xOtherKey"), Some("Other_Key"));
        assert_eq!(literal_letter.matching_key("xApiKey"), None);

        let folded_letter = matcher_with(
            &["apizkey"],
            &[],
            KeyMatcherOptions {
                separators: "Z_".to_owned(),
                ..both()
            },
        );
        assert_eq!(folded_letter.matching_key("xApiKey"), Some("apizkey"));

        let non_separator_letter = matcher_with(
            &["apiqkey"],
            &[],
            KeyMatcherOptions {
                separators: "Z_".to_owned(),
                ..both()
            },
        );
        assert_eq!(non_separator_letter.matching_key("xApiKey"), None);
    }

    #[test]
    fn key_matcher_composition_ranks_competing_raw_and_camel_matches() {
        let options = || KeyMatcherOptions {
            split_camel_case: true,
            separator_equivalence: true,
            ..segment_options("._-")
        };

        let literal = matcher_with(&["apikey", "api_key"], &[], options());
        assert_eq!(literal.matching_key("xApiKey"), Some("apikey"));

        let longer_cover = matcher_with(&["api", "api_key"], &[], options());
        assert_eq!(longer_cover.matching_key("apiKey"), Some("api_key"));
    }

    #[test]
    fn key_matcher_answers_identically_across_the_stack_buffer_boundary() {
        let matcher = matcher_with(
            &["api_key"],
            &[],
            KeyMatcherOptions {
                split_camel_case: true,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        for total in [
            KEY_MATCHER_STACK_BYTES - 1,
            KEY_MATCHER_STACK_BYTES,
            KEY_MATCHER_STACK_BYTES + 1,
            KEY_MATCHER_STACK_BYTES * 4,
        ] {
            let camel = format!("{}ApiKey", "x".repeat(total - 6));
            assert_eq!(camel.len(), total);
            assert_eq!(matcher.matching_key(&camel), Some("api_key"), "{total}");
            let flat = format!("{}apikey", "x".repeat(total - 6));
            assert_eq!(flat.len(), total);
            assert_eq!(matcher.matching_key(&flat), None, "{total}");
        }
    }

    #[test]
    fn key_matcher_refuses_camel_splitting_outside_segment_mode() {
        for mode in [KeyMode::Exact, KeyMode::Substring] {
            let split = CompiledKeyMatcher::compile_with_options(
                vec!["api".to_owned()],
                vec![],
                KeyMatcherOptions {
                    mode,
                    split_camel_case: true,
                    ..segment_options("._-")
                },
            )
            .err()
            .expect("split_camel_case needs segment mode");
            assert!(split.message().contains("split_camel_case"));
        }
    }

    #[test]
    fn key_matcher_refuses_invalid_separator_equivalence_options() {
        let substring = CompiledKeyMatcher::compile_with_options(
            vec!["api_key".to_owned()],
            vec![],
            KeyMatcherOptions {
                mode: KeyMode::Substring,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        )
        .err()
        .expect("separator_equivalence needs exact or segment matching");
        assert!(substring.message().contains("separator_equivalence"));

        for mode in [KeyMode::Exact, KeyMode::Segment] {
            let separatorless = CompiledKeyMatcher::compile_with_options(
                vec!["api_key".to_owned()],
                vec![],
                KeyMatcherOptions {
                    mode,
                    separator_equivalence: true,
                    ..segment_options("")
                },
            )
            .err()
            .expect("separator_equivalence needs a separator to fold into");
            assert!(separatorless.message().contains("separator_equivalence"));
        }
    }

    #[test]
    fn key_matcher_pins_the_contiguous_nfa() {
        // The default auto-selector builds a dense DFA for a pattern set this
        // small, which is the memory profile the lean build must not carry.
        let matcher = matcher(&["api", "key"], &[], KeyMode::Segment, "._-");
        assert_eq!(
            matcher.automaton.as_ref().expect("automaton").kind(),
            AhoCorasickKind::ContiguousNFA
        );
    }

    // --- Unicode case folding -----------------------------------------------

    fn unicode_options(separators: &str) -> KeyMatcherOptions {
        KeyMatcherOptions {
            case_fold: KeyCaseFold::Unicode,
            ..segment_options(separators)
        }
    }

    fn unicode_matcher(
        keys: &[&str],
        exact: &[&str],
        mode: KeyMode,
        separators: &str,
    ) -> CompiledKeyMatcher {
        matcher_with(
            keys,
            exact,
            KeyMatcherOptions {
                mode,
                ..unicode_options(separators)
            },
        )
    }

    #[test]
    fn key_matcher_unicode_folding_matches_case_equivalents_across_modes() {
        let segment = unicode_matcher(
            &["passwd", "api_key", "admin"],
            &[],
            KeyMode::Segment,
            "._-",
        );
        for (query, expected) in [
            ("x.paſswd", Some("passwd")),
            ("PAſSWD", Some("passwd")),
            ("api_Key", Some("api_key")),
            ("x.API_KEY", Some("api_key")),
            ("admİn", Some("admin")),
            ("admın", Some("admin")),
            ("ADMİN", Some("admin")),
            ("x.paſswd.token", Some("passwd")),
            ("логін.пароль", None),
        ] {
            assert_eq!(segment.matching_key(query), expected, "segment {query:?}");
        }

        let scripts = unicode_matcher(&["пароль", "κωδικος", "café"], &[], KeyMode::Segment, "._-");
        for (query, expected) in [
            ("secret.ПАРОЛЬ", Some("пароль")),
            ("ΚΩΔΙΚΟΣ", Some("κωδικος")),
            ("x.CAFÉ", Some("café")),
        ] {
            assert_eq!(scripts.matching_key(query), expected, "script {query:?}");
        }

        let exact = unicode_matcher(&["ſecret"], &[], KeyMode::Exact, "");
        assert_eq!(exact.matching_key("SECRET"), Some("ſecret"));
        assert_eq!(exact.matching_key("x.SECRET"), None);

        let exact_literals = unicode_matcher(&[], &["ſecret", "admİn"], KeyMode::Exact, "");
        assert_eq!(exact_literals.matching_key("SECRET"), Some("ſecret"));
        assert_eq!(exact_literals.matching_key("ADMIN"), Some("admİn"));
        assert_eq!(exact_literals.matching_key("x.sſecret"), None);

        let substring = unicode_matcher(&["passwd"], &[], KeyMode::Substring, "");
        assert_eq!(substring.matching_key("xpaſswd.y"), Some("passwd"));
    }

    #[test]
    fn key_matcher_unicode_ascii_queries_match_registrations_folded_to_ascii() {
        // An ASCII query stays on the raw-haystack fast path even though the
        // registered spellings need Unicode folding to reach the same patterns.
        let matcher = unicode_matcher(
            &["paſswd", "apiKey", "admİn", "admın"],
            &[],
            KeyMode::Segment,
            "._-",
        );
        for (query, expected) in [
            ("x.PASSWD", Some("paſswd")),
            ("APIKEY", Some("apiKey")),
            ("x.ADMIN", Some("admİn")),
        ] {
            assert_eq!(matcher.matching_key(query), expected, "{query:?}");
        }
        assert_eq!(matcher.matching_key("x.ADMINS"), None);
    }

    #[test]
    fn key_matcher_unicode_folding_rejects_full_folding_expansions() {
        // The default ASCII fold sees none of these equivalents.
        let ascii = matcher(&["ss", "fi", "passwd"], &[], KeyMode::Substring, "");
        assert_eq!(ascii.matching_key("paſswd"), None);
        assert_eq!(ascii.matching_key("ẞ"), None);

        // Simple folding keeps `ß` and `ﬁ` one scalar wide: no `ss`, no `fi`.
        let unicode = unicode_matcher(&["ss", "fi", "passwd"], &[], KeyMode::Substring, "");
        for query in ["ß", "ẞ", "paßwd", "ﬁ"] {
            assert_eq!(unicode.matching_key(query), None, "{query:?}");
        }

        // ...but the two sharp-S spellings are their own case pair.
        let sharp_s = unicode_matcher(&["ß"], &[], KeyMode::Segment, "_-.");
        assert_eq!(sharp_s.matching_key("ẞ"), Some("ß"));
        assert_eq!(sharp_s.matching_key("SS"), None);
    }

    #[test]
    fn key_matcher_unicode_folding_and_separators_meet_in_one_canonical_space() {
        // A folded scalar can be a configured separator letter (`ſ` -> `s`),
        // so registered and queried spellings both canonicalize to it.
        let s_separator = matcher_with(
            &["aſb"],
            &[],
            KeyMatcherOptions {
                separators: "s".to_owned(),
                separator_equivalence: true,
                case_fold: KeyCaseFold::Unicode,
                ..KeyMatcherOptions::default()
            },
        );
        for query in ["asb", "aSb", "aſb"] {
            assert_eq!(s_separator.matching_key(query), Some("aſb"), "{query:?}");
        }

        let k_separator = matcher_with(
            &["a_b"],
            &[],
            KeyMatcherOptions {
                separators: "k_".to_owned(),
                separator_equivalence: true,
                case_fold: KeyCaseFold::Unicode,
                ..KeyMatcherOptions::default()
            },
        );
        for query in ["aKb", "akb", "aKb", "a_b"] {
            assert_eq!(k_separator.matching_key(query), Some("a_b"), "{query:?}");
        }

        // Without equivalence, a folded separator letter is still a boundary.
        let boundary = matcher_with(
            &["b"],
            &[],
            KeyMatcherOptions {
                separators: "k_".to_owned(),
                separator_equivalence: false,
                case_fold: KeyCaseFold::Unicode,
                ..KeyMatcherOptions::default()
            },
        );
        for query in ["aKb", "akb", "aKb"] {
            assert_eq!(boundary.matching_key(query), Some("b"), "{query:?}");
        }

        // No non-ASCII scalar folds to ASCII punctuation, so `K` is a `k`, not
        // a separator, for the default separator alphabet.
        let punctuation = matcher_with(
            &["a_b"],
            &[],
            KeyMatcherOptions {
                separator_equivalence: true,
                ..unicode_options("._-")
            },
        );
        assert_eq!(punctuation.matching_key("aKb"), None);
        let literal = unicode_matcher(&["akb"], &[], KeyMode::Segment, "._-");
        assert_eq!(literal.matching_key("aKb"), Some("akb"));

        // The same fold-first order holds when `exact` covers the whole
        // input, and a scalar that folds to a non-separator letter is that
        // letter rather than a separator.
        let exact_default = matcher_with(
            &["api_key"],
            &[],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separator_equivalence: true,
                case_fold: KeyCaseFold::Unicode,
                ..KeyMatcherOptions::default()
            },
        );
        assert_eq!(exact_default.matching_key("api_key"), Some("api_key"));
        assert_eq!(exact_default.matching_key("api-key"), Some("api_key"));
        assert_eq!(exact_default.matching_key("apiKey"), None);

        let exact_k = matcher_with(
            &["a_b"],
            &[],
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                separators: "k_".to_owned(),
                separator_equivalence: true,
                case_fold: KeyCaseFold::Unicode,
                ..KeyMatcherOptions::default()
            },
        );
        assert_eq!(exact_k.matching_key("aKb"), Some("a_b"));
    }

    #[test]
    fn key_matcher_unicode_folding_keeps_camel_boundaries_on_raw_ascii_bytes() {
        let options = || KeyMatcherOptions {
            split_camel_case: true,
            separator_equivalence: true,
            ..unicode_options("_-.")
        };

        // Pass 1: a raw boundary still segments a folded haystack.
        let single = matcher_with(&["passwd"], &[], options());
        assert_eq!(single.matching_key("xPaſswdKey"), Some("passwd"));
        // Pass 2: the virtual boundaries are materialized around folded bytes.
        let multi = matcher_with(&["passwd_key"], &[], options());
        assert_eq!(multi.matching_key("xPaſswdKey"), Some("passwd_key"));
        let user_api = matcher_with(&["user_api"], &[], options());
        assert_eq!(user_api.matching_key("userApı"), Some("user_api"));
        // Byte growth before the raw boundary must not shift the mapped span.
        let grown_prefix = matcher_with(&["api_key"], &[], options());
        assert_eq!(grown_prefix.matching_key("ȺxApiKey"), Some("api_key"));

        // A non-ASCII scalar is never a camel boundary, even when it folds to
        // ASCII: `K` folds to `k`, not to an uppercase `K`.
        let no_boundary_at_kelvin = matcher_with(&["apikey"], &[], options());
        assert_eq!(
            no_boundary_at_kelvin.matching_key("xApiKey"),
            Some("apikey")
        );
        for keys in [["api_key"], ["key"]] {
            let split = matcher_with(&keys, &[], options());
            assert_eq!(split.matching_key("xApiKey"), None, "{keys:?}");
        }
        // ...nor is `ı` followed by an ASCII uppercase a boundary.
        let dotless_i = matcher_with(&["apikey"], &[], options());
        assert_eq!(dotless_i.matching_key("xApıKey"), Some("apikey"));
        for keys in [["api"], ["api_key"], ["key"]] {
            let split = matcher_with(&keys, &[], options());
            assert_eq!(split.matching_key("xApıKey"), None, "{keys:?}");
        }
    }

    #[test]
    fn key_matcher_unicode_folding_maps_folded_spans_back_to_raw_bytes() {
        // Growing folds (2 -> 3 UTF-8 bytes) before and inside a match.
        let grown = unicode_matcher(&["aⱥb", "key"], &[], KeyMode::Substring, "");
        assert_eq!(grown.matching_key("aȺb"), Some("aⱥb"));
        assert_eq!(grown.matching_key("xȺkey"), Some("key"));

        // Shrinking folds (3 -> 1 and 2 -> 1 bytes) before, inside, and after.
        let shrunk = unicode_matcher(&["key", "apikey", "passwd"], &[], KeyMode::Substring, "");
        assert_eq!(shrunk.matching_key("Key"), Some("key"));
        assert_eq!(shrunk.matching_key("apiKey"), Some("apikey"));
        assert_eq!(shrunk.matching_key("paſswd!"), Some("passwd"));

        // The longest cover ranks first across a grow, and the earliest raw
        // start across a shrink.
        let covers = unicode_matcher(&["Ⱥb", "Ⱥbcd"], &[], KeyMode::Substring, "");
        assert_eq!(covers.matching_key("Ⱥbcd"), Some("Ⱥbcd"));
        let starts = unicode_matcher(&["key", "aKey"], &[], KeyMode::Substring, "");
        assert_eq!(starts.matching_key("aKey"), Some("aKey"));

        // Literal-spelling resolution also uses the mapped raw cover: the
        // registered spelling present in the input outranks its canonical peer.
        let literal = matcher_with(
            &["passwd_key", "paſswd-key"],
            &[],
            KeyMatcherOptions {
                separator_equivalence: true,
                ..unicode_options("._-")
            },
        );
        assert_eq!(literal.matching_key("x.PAſSWD-KEY"), Some("paſswd-key"));

        // A growing scalar before the match pushes the folded buffer across
        // the 256-byte stack window; the answer is the same on either side.
        // (Each `Ⱥ` is 2 raw bytes and 3 folded ones, so the boundary sits at
        // 83 of them plus the seven folded bytes of the registered key.)
        let long = unicode_matcher(&["api_key"], &[], KeyMode::Substring, "_-.");
        for scalars in [82, 83, 84, 512] {
            let key = format!("{}api_Key", "Ⱥ".repeat(scalars));
            assert_eq!(long.matching_key(&key), Some("api_key"), "{scalars}");
        }
    }

    #[test]
    fn key_matcher_refuses_unicode_folding_for_sensitive_matching() {
        let refused = CompiledKeyMatcher::compile_with_options(
            vec!["a".to_owned()],
            vec![],
            KeyMatcherOptions {
                case_insensitive: false,
                ..unicode_options("._-")
            },
        )
        .err()
        .expect("unicode folding without case insensitivity must be refused");
        assert_eq!(refused.kind(), RedactorErrorKind::Refused);
        assert!(refused.message().contains("case_insensitive=true"));

        // Naming the default explicitly is a legal, sensitive matcher.
        let sensitive = matcher_with(
            &["Token"],
            &[],
            KeyMatcherOptions {
                case_insensitive: false,
                case_fold: KeyCaseFold::Ascii,
                ..segment_options("._-")
            },
        );
        assert_eq!(sensitive.matching_key("Token"), Some("Token"));
        assert_eq!(sensitive.matching_key("token"), None);
        assert_eq!(
            KeyCaseFold::from_name("unicode"),
            Some(KeyCaseFold::Unicode)
        );
        assert_eq!(KeyCaseFold::from_name("ascii"), Some(KeyCaseFold::Ascii));
        assert_eq!(KeyCaseFold::from_name("full"), None);
        assert_eq!(KeyCaseFold::NAMES, ["ascii", "unicode"]);
    }

    #[test]
    fn key_scratch_spills_from_stack_to_heap_and_reuses_the_heap() {
        let mut scratch = KeyScanScratch::new();
        for byte in 0..=255u8 {
            scratch.push(byte);
        }
        assert!(
            scratch.heap.is_none(),
            "the window itself stays on the stack"
        );
        assert_eq!(scratch.len(), 2 * KEY_MATCHER_STACK_BYTES);
        assert_eq!(scratch.as_slice(), (0..=255u8).collect::<Vec<u8>>());

        scratch.push(0xAA);
        assert_eq!(scratch.len(), 257);
        assert!(scratch.heap.is_some(), "the 257th byte spills to the heap");
        assert_eq!(&scratch.as_slice()[..256], (0..=255u8).collect::<Vec<u8>>());
        assert_eq!(scratch.as_slice()[256], 0xAA);

        // `clear` reuses the spilled buffer rather than dropping back to it.
        scratch.clear();
        assert_eq!(scratch.len(), 0);
        scratch.push_slice(b"after spill");
        assert_eq!(scratch.as_slice(), b"after spill");
    }

    #[test]
    fn key_scratch_push_slice_spills_in_one_step_and_stays_linear() {
        let mut scratch = KeyScanScratch::new();
        scratch.push_slice(&[0x01; 200]);
        assert!(scratch.heap.is_none(), "200 bytes fit the 256-byte window");
        scratch.push_slice(&[0x02; 56]);
        assert_eq!(scratch.len(), 256);
        assert!(scratch.heap.is_none(), "256 bytes exactly fill the window");
        scratch.push_slice(&[0x02; 1]);
        assert_eq!(scratch.len(), 257);
        assert!(scratch.heap.is_some(), "257 bytes spill in one step");
        assert!(scratch.as_slice()[..200].iter().all(|&byte| byte == 0x01));
        assert!(scratch.as_slice()[200..].iter().all(|&byte| byte == 0x02));

        let payload: Vec<u8> = (0..4096u32).map(|i| (i % 251) as u8).collect();
        let mut big = KeyScanScratch::new();
        big.push_slice(&payload);
        assert_eq!(big.as_slice(), payload.as_slice());
        assert!(
            big.heap
                .as_ref()
                .is_some_and(|heap| heap.capacity() >= payload.len())
        );
    }

    // --- the compiled input cap --------------------------------------------

    fn limited(
        keys: &[&str],
        max_input_chars: Option<usize>,
        policy: KeyMatcherLimitPolicy,
    ) -> LimitedKeyMatcher {
        LimitedKeyMatcher::new(
            matcher(keys, &[], KeyMode::Segment, "._-"),
            max_input_chars,
            policy,
        )
    }

    #[test]
    fn the_policy_reports_its_closed_spelling_set() {
        assert_eq!(KeyMatcherLimitPolicy::NAMES, ["throw", "match"]);
        for (policy, name) in [
            (KeyMatcherLimitPolicy::Throw, "throw"),
            (KeyMatcherLimitPolicy::Match, "match"),
        ] {
            assert_eq!(policy.as_str(), name);
            assert_eq!(KeyMatcherLimitPolicy::from_name(name), Some(policy));
        }
        assert_eq!(KeyMatcherLimitPolicy::from_name("redact"), None);
        assert_eq!(
            KeyMatcherLimitPolicy::default(),
            KeyMatcherLimitPolicy::Throw
        );
    }

    #[test]
    fn the_cap_is_inclusive_and_counts_scalar_values() {
        let limiter = limited(&["token"], Some(5), KeyMatcherLimitPolicy::Throw);
        assert_eq!(limiter.matching_key("token").expect("fits"), Some("token"));
        assert!(limiter.is_sensitive("token").expect("fits"));

        // Three scalars whatever their UTF-8 widths, and the cap is inclusive.
        let three = limited(&["token"], Some(3), KeyMatcherLimitPolicy::Throw);
        for text in ["", "abc", "ééé", "a\u{1f600}b"] {
            assert!(three.matching_key(text).is_ok(), "{text:?} fits the cap");
            assert!(three.is_sensitive(text).is_ok(), "{text:?} fits the cap");
        }
        for text in ["abcd", "éééé", "\u{1f600}\u{1f600}\u{1f600}\u{1f600}"] {
            assert!(
                three.matching_key(text).is_err(),
                "{text:?} is past the cap"
            );
            assert!(
                three.is_sensitive(text).is_err(),
                "{text:?} is past the cap"
            );
        }
    }

    #[test]
    fn a_throwing_policy_refuses_both_queries_past_the_cap() {
        let limiter = limited(&["token"], Some(5), KeyMatcherLimitPolicy::Throw);
        let matching = limiter
            .matching_key("x.token")
            .expect_err("matching_key refuses past the cap");
        let sensitive = limiter
            .is_sensitive("x.token")
            .expect_err("is_sensitive refuses under throw");
        for error in [matching, sensitive] {
            assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);
            assert_eq!(
                error.message(),
                "max_input_chars exceeded: more than 5 characters"
            );
        }
    }

    #[test]
    fn a_matching_policy_answers_is_sensitive_true_and_still_refuses_matching_key() {
        let limiter = limited(&["token"], Some(5), KeyMatcherLimitPolicy::Match);
        assert!(
            limiter.is_sensitive("x.token").expect("fails closed"),
            "a key nobody could examine is treated as sensitive"
        );
        let error = limiter
            .matching_key("x.token")
            .expect_err("a key name is never fabricated");
        assert_eq!(error.kind(), RedactorErrorKind::InputLimitExceeded);

        // Within the cap the policy changes nothing.
        assert!(!limiter.is_sensitive("nope").expect("fits"));
        assert_eq!(limiter.matching_key("token").expect("fits"), Some("token"));
    }

    #[test]
    fn an_unbounded_matcher_answers_exactly_the_underlying_matcher() {
        let keys = ["token", "api_key", "passwd"];
        let raw = matcher(&keys, &[], KeyMode::Segment, "._-");
        let limiter = LimitedKeyMatcher::new(
            matcher(&keys, &[], KeyMode::Segment, "._-"),
            None,
            KeyMatcherLimitPolicy::Match,
        );
        for key in [
            "token",
            "x.token",
            "api.key",
            "api_key",
            "passwd",
            "x.passwd!",
            "nope",
            "",
        ] {
            assert_eq!(
                limiter.is_sensitive(key).expect("unbounded"),
                raw.is_sensitive(key),
                "is_sensitive({key:?})"
            );
            assert_eq!(
                limiter.inner().is_sensitive(key),
                raw.is_sensitive(key),
                "inner().is_sensitive({key:?})"
            );
            assert_eq!(
                limiter.matching_key(key).expect("unbounded"),
                raw.matching_key(key),
                "matching_key({key:?})"
            );
            assert_eq!(
                limiter.inner().matching_key(key),
                raw.matching_key(key),
                "inner().matching_key({key:?})"
            );
        }
        assert_eq!(limiter.max_input_chars(), None);
        assert_eq!(limiter.len(), raw.len());
        assert!(!limiter.is_empty());
    }

    // --- cross-surface parity -----------------------------------------------
    //
    // The shared matrix at tests/key_matcher_parity.json is the one document
    // every surface's hermetic suite consumes: this adapter maps a portable
    // spec document onto `compile_with_options` (the same defaults the WASM
    // binding layer applies, mirrored here rather than imported — the core
    // has no production JSON API), and the assertions pin identical
    // `is_sensitive` / `matching_key` / refusal outcomes. serde_json is a
    // `full` dependency, so the lean redaction lane (which shares the file
    // but not the JSON edge) leaves this cell out.
    #[cfg(feature = "full")]
    fn parity_strings(spec: &serde_json::Value, field: &str) -> Vec<String> {
        match spec.get(field) {
            Some(value) => value
                .as_array()
                .expect("key list must be an array")
                .iter()
                .map(|entry| entry.as_str().expect("a string key entry").to_owned())
                .collect(),
            None => Vec::new(),
        }
    }

    #[cfg(feature = "full")]
    fn parity_options(spec: &serde_json::Value) -> KeyMatcherOptions {
        let mut options = KeyMatcherOptions::default();
        if let Some(value) = spec.get("match_mode") {
            let name = value.as_str().expect("match_mode must be a string");
            options.mode = KeyMode::from_name(name).expect("a portable match mode");
        }
        if let Some(value) = spec.get("separators") {
            options.separators = value
                .as_str()
                .expect("separators must be a string")
                .to_owned();
        }
        if let Some(value) = spec.get("case_insensitive") {
            options.case_insensitive = value.as_bool().expect("case_insensitive must be a bool");
        }
        if let Some(value) = spec.get("case_fold") {
            let name = value.as_str().expect("case_fold must be a string");
            options.case_fold = KeyCaseFold::from_name(name).expect("a portable case fold");
        }
        if let Some(value) = spec.get("split_camel_case") {
            options.split_camel_case = value.as_bool().expect("split_camel_case must be a bool");
        }
        if let Some(value) = spec.get("separator_equivalence") {
            options.separator_equivalence = value
                .as_bool()
                .expect("separator_equivalence must be a bool");
        }
        options
    }

    #[cfg(feature = "full")]
    fn parity_policy(spec: &serde_json::Value) -> KeyMatcherLimitPolicy {
        match spec.get("on_limit_exceeded") {
            None => KeyMatcherLimitPolicy::Throw,
            Some(value) => {
                let name = value.as_str().expect("on_limit_exceeded must be a string");
                KeyMatcherLimitPolicy::from_name(name).expect("a portable policy")
            }
        }
    }

    /// The refusal kind an expectation spells as `{"refused": "<kind>"}`, or
    /// `None` for a value expectation.
    #[cfg(feature = "full")]
    fn parity_refusal(value: &serde_json::Value) -> Option<&str> {
        value.get("refused").and_then(|kind| kind.as_str())
    }

    /// The matcher a portable spec document compiles to, or a panic naming the
    /// parity case that expected it to be accepted.
    #[cfg(feature = "full")]
    fn parity_matcher(spec: &serde_json::Value, name: &str) -> CompiledKeyMatcher {
        CompiledKeyMatcher::compile_with_options(
            parity_strings(spec, "keys"),
            parity_strings(spec, "exact_keys"),
            parity_options(spec),
        )
        .unwrap_or_else(|err| panic!("parity case {name} refused: {}", err.message()))
    }

    #[cfg(feature = "full")]
    #[test]
    fn key_matcher_matches_the_cross_surface_parity_matrix() {
        let matrix: serde_json::Value =
            serde_json::from_str(include_str!("../tests/key_matcher_parity.json"))
                .expect("the matrix parses");
        for case in matrix["matches"].as_array().expect("match cases") {
            let name = case["name"].as_str().expect("a case name");
            let matcher = parity_matcher(&case["spec"], name);
            for query in case["queries"].as_array().expect("queries") {
                let key = query["key"].as_str().expect("a query key");
                // `null` is the fixture's spelling of "no match", so a query
                // that omits `match` — or carries a non-string one — would
                // otherwise pass silently as an expectation of no match.
                let expected = query
                    .get("match")
                    .filter(|value| value.is_null() || value.is_string())
                    .unwrap_or_else(|| {
                        panic!("parity case {name}: query {key:?} needs a string or null \"match\"")
                    })
                    .as_str();
                assert_eq!(
                    matcher.matching_key(key),
                    expected,
                    "parity case {name}: matching_key({key:?})"
                );
                assert_eq!(
                    matcher.is_sensitive(key),
                    expected.is_some(),
                    "parity case {name}: is_sensitive({key:?})"
                );
            }
        }
        for case in matrix["refusals"].as_array().expect("refusal cases") {
            let spec = &case["spec"];
            let err = CompiledKeyMatcher::compile_with_options(
                parity_strings(spec, "keys"),
                parity_strings(spec, "exact_keys"),
                parity_options(spec),
            )
            .err()
            .unwrap_or_else(|| {
                panic!(
                    "parity refusal {} was accepted",
                    case["name"].as_str().expect("a case name")
                )
            });
            assert!(!err.message().is_empty(), "a refusal carried no message");
        }
        for case in matrix["limits"].as_array().expect("limit cases") {
            let spec = &case["spec"];
            let name = case["name"].as_str().expect("a case name");
            let matcher = LimitedKeyMatcher::new(
                parity_matcher(spec, name),
                spec.get("max_input_chars")
                    .map(|value| value.as_u64().expect("an unsigned cap") as usize),
                parity_policy(spec),
            );
            for query in case["queries"].as_array().expect("queries") {
                let key = query["key"].as_str().expect("a query key");
                let matching = &query["matching_key"];
                match parity_refusal(matching) {
                    Some(kind) => {
                        let error = matcher.matching_key(key).unwrap_err();
                        assert_eq!(
                            error.kind().as_str(),
                            kind,
                            "parity case {name}: matching_key({key:?})"
                        );
                    }
                    None => assert_eq!(
                        matcher.matching_key(key).unwrap_or_else(|err| panic!(
                            "parity case {name}: matching_key({key:?}) refused: {}",
                            err.message()
                        )),
                        matching.as_str(),
                        "parity case {name}: matching_key({key:?})"
                    ),
                }
                let sensitive = &query["is_sensitive"];
                match parity_refusal(sensitive) {
                    Some(kind) => {
                        let error = matcher.is_sensitive(key).unwrap_err();
                        assert_eq!(
                            error.kind().as_str(),
                            kind,
                            "parity case {name}: is_sensitive({key:?})"
                        );
                    }
                    None => assert_eq!(
                        matcher.is_sensitive(key).unwrap_or_else(|err| panic!(
                            "parity case {name}: is_sensitive({key:?}) refused: {}",
                            err.message()
                        )),
                        sensitive.as_bool().expect("a bool expectation"),
                        "parity case {name}: is_sensitive({key:?})"
                    ),
                }
            }
        }
    }

    // --- kv suffix trie -----------------------------------------------------

    fn kv_matcher(keys: &[&str], options: KeyMatcherOptions) -> CompiledKeyMatcher {
        CompiledKeyMatcher::compile_for_kv(keys.iter().map(|k| (*k).to_owned()).collect(), options)
            .expect("kv matcher compiles")
    }

    #[test]
    fn kv_suffix_trie_is_built_only_for_kv_exact_and_segment_flavors() {
        let standalone = matcher(&["api_key"], &[], KeyMode::Segment, "._-");
        assert!(standalone.automaton.is_some());
        assert!(standalone.kv_suffix_trie.is_none());
        assert!(standalone.kv_substring_automaton.is_none());

        for mode in [KeyMode::Exact, KeyMode::Segment] {
            let kv = kv_matcher(
                &["api_key"],
                KeyMatcherOptions {
                    mode,
                    ..segment_options("._-")
                },
            );
            assert!(kv.automaton.is_none());
            assert!(kv.kv_suffix_trie.is_some());
            assert!(kv.kv_substring_automaton.is_none());
        }

        let kv_sub = kv_matcher(
            &["api_key"],
            KeyMatcherOptions {
                mode: KeyMode::Substring,
                ..segment_options("._-")
            },
        );
        assert!(kv_sub.automaton.is_none());
        assert!(kv_sub.kv_suffix_trie.is_none());
        assert!(kv_sub.kv_substring_automaton.is_some());
    }

    #[test]
    fn kv_suffix_key_offers_nested_prefixes_longest_first_with_boundary_fallthrough() {
        let keys: Vec<String> = (1..=64).map(|n| "a".repeat(n)).collect();
        let compiled = CompiledKeyMatcher::compile_for_kv(
            keys,
            KeyMatcherOptions {
                mode: KeyMode::Exact,
                ..segment_options("._-")
            },
        )
        .expect("compiles");
        let text = format!("x{}=secret", "a".repeat(64));
        let end = text.find('=').expect("delimiter");
        let mut scratch = KeyScanScratch::new();
        let mut offered = Vec::new();
        let picked = compiled.suffix_key(&text, end, 0, &mut scratch, &mut |hit| {
            offered.push(hit.start);
            // Reject the longest 3 suffixes; accept the 4th (start == 4).
            hit.start == 4
        });
        assert_eq!(picked, Some(4));
        assert_eq!(offered, vec![1, 2, 3, 4]);

        // Floor bounds the lookup's left edge: starts before floor are unseen.
        offered.clear();
        let bounded = compiled.suffix_key(&text, end, 60, &mut scratch, &mut |hit| {
            offered.push(hit.start);
            true
        });
        assert_eq!(bounded, Some(60));
        assert_eq!(offered, vec![60]);

        // Impossible final byte returns None without offering any candidate.
        offered.clear();
        let miss = compiled.suffix_key("zzzz=1", 4, 0, &mut scratch, &mut |hit| {
            offered.push(hit.start);
            true
        });
        assert_eq!(miss, None);
        assert!(offered.is_empty());
    }

    #[test]
    fn kv_suffix_key_handles_unicode_length_changing_folds() {
        // Growing fold (Ⱥ 2 bytes -> ⱥ 3 bytes) and shrinking folds
        // (K 3 bytes -> k 1 byte, ſ 2 bytes -> s 1 byte, İ/ı 2 bytes -> i 1 byte).
        let compiled = kv_matcher(
            &["aⱥb", "api_key", "passwd", "admin"],
            KeyMatcherOptions {
                mode: KeyMode::Segment,
                case_fold: KeyCaseFold::Unicode,
                ..segment_options("._-")
            },
        );
        let mut scratch = KeyScanScratch::new();
        for (input, expected_key) in [
            ("x.aȺb=1", "aȺb"),
            ("x.API_KEY=1", "API_KEY"),
            ("x.PAſSWD=1", "PAſSWD"),
            ("x.ADMİN=1", "ADMİN"),
            ("x.admın=1", "admın"),
        ] {
            let end = input.find('=').expect("delimiter");
            let start = compiled.suffix_key(input, end, 0, &mut scratch, &mut |hit| {
                hit.start == 0 || compiled.is_separator(input.as_bytes()[hit.start - 1])
            });
            let expected_start = input.find(expected_key).expect("expected key");
            assert_eq!(start, Some(expected_start), "input={input:?}");
            assert_eq!(&input[start.unwrap()..end], expected_key);
        }
    }

    #[test]
    fn kv_suffix_key_composes_camel_splitting_with_separator_equivalence_and_leading_separator() {
        let compiled = kv_matcher(
            &["api_key", "_key", "key"],
            KeyMatcherOptions {
                mode: KeyMode::Segment,
                split_camel_case: true,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        let mut scratch = KeyScanScratch::new();

        // `xApiKey`: longest suffix is `ApiKey` at offset 1 (via virtual
        // separator for `api_key`), with `camel_boundary == true`.
        let mut seen = Vec::new();
        let hit = compiled.suffix_key("xApiKey=1", 7, 0, &mut scratch, &mut |candidate| {
            seen.push((candidate.start, candidate.camel_boundary));
            candidate.camel_boundary
        });
        assert_eq!(hit, Some(1));
        assert_eq!(seen, vec![(1, true)]);

        // Leading-separator `_key` on `userKey`: virtual camel separator at
        // offset 4 matches `_key` with raw start 4 and `camel_boundary == true`.
        let leading_only = kv_matcher(
            &["_key"],
            KeyMatcherOptions {
                mode: KeyMode::Segment,
                split_camel_case: true,
                separator_equivalence: true,
                ..segment_options("._-")
            },
        );
        let mut leading_seen = Vec::new();
        let hit = leading_only.suffix_key("userKey=1", 7, 0, &mut scratch, &mut |candidate| {
            leading_seen.push((candidate.start, candidate.camel_boundary));
            true
        });
        assert_eq!(hit, Some(4));
        assert_eq!(leading_seen, vec![(4, true)]);

        // Boundary fallthrough when the longer camel suffix is rejected:
        // `xApiKey` offers start 1 (`ApiKey`) first, then falls through to
        // start 4 (`Key`).
        seen.clear();
        let fallback = compiled.suffix_key("xApiKey=1", 7, 0, &mut scratch, &mut |candidate| {
            seen.push((candidate.start, candidate.camel_boundary));
            candidate.start == 4
        });
        assert_eq!(fallback, Some(4));
        assert_eq!(seen, vec![(1, true), (4, true)]);
    }

    #[cfg(debug_assertions)]
    #[test]
    #[should_panic(expected = "KeyMatcherFlavor::Standalone")]
    fn kv_flavored_matcher_rejects_whole_key_queries_in_debug_builds() {
        let kv = kv_matcher(&["api_key"], segment_options("._-"));
        let _ = kv.matching_key("api_key");
    }
}
